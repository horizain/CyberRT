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

#ifndef CYBER_TOOLS_CYBER_MONITOR_MONITOR_ENGINE_H_
#define CYBER_TOOLS_CYBER_MONITOR_MONITOR_ENGINE_H_

#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <deque>
#include <functional>
#include <iomanip>
#include <locale>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "google/protobuf/io/zero_copy_stream.h"
#include "google/protobuf/text_format.h"

#include "cyber/cyber.h"
#include "cyber/message/external_memory_handle.h"
#include "cyber/message/pod_decoder.h"
#include "cyber/message/pod_numeric.h"
#include "cyber/message/pod_schema.h"
#include "cyber/message/protobuf_factory.h"
#include "cyber/message/raw_message.h"
#include "cyber/node/node.h"
#include "cyber/node/reader.h"
#include "cyber/proto/role_attributes.pb.h"
#include "cyber/proto/topology_change.pb.h"
#include "cyber/service_discovery/zenoh_topology_beacon.h"
#include "cyber/tools/pod_trend.h"
#include "cyber/transport/backend/monitor_preview.h"
#include "cyber/transport/backend/transport_backend.h"

namespace apollo {
namespace cyber {
namespace tools {

struct MonitorConfig {
  uint64_t sample_interval_ms = 100;   // Min ms between payload copies/channel
  size_t max_preview_bytes = 65536;    // Cap copied payload bytes per sample
  size_t max_active_subs = 8;          // Cap concurrent pinned subscriptions
  uint64_t stale_timeout_ms = 2000;    // Mark channel stale after silence
  bool zenoh_preview = false;          // Read sampled preview keys for Zenoh

  void Clamp() {
    sample_interval_ms = std::clamp<uint64_t>(sample_interval_ms, 10, 5000);
    max_preview_bytes = std::clamp<size_t>(max_preview_bytes, 256, 1u << 20);
    max_active_subs = std::clamp<size_t>(max_active_subs, 1, 64);
    // Must be >= 500 ms so it aligns with the 500 ms rate window.
    stale_timeout_ms = std::clamp<uint64_t>(stale_timeout_ms, 500, 60000);
  }
};

enum class ChannelSortMode {
  kName = 0,
  kHzDesc = 1,
  kBandwidthDesc = 2,
  kBackend = 3,
  kWritersDesc = 4,
};

inline const char* SortModeLabel(ChannelSortMode mode) {
  switch (mode) {
    case ChannelSortMode::kName:
      return "Name";
    case ChannelSortMode::kHzDesc:
      return "Hz";
    case ChannelSortMode::kBandwidthDesc:
      return "Bandwidth";
    case ChannelSortMode::kBackend:
      return "Backend";
    case ChannelSortMode::kWritersDesc:
      return "Writers";
  }
  return "Name";
}

inline ChannelSortMode NextSortMode(ChannelSortMode mode) {
  const int next = (static_cast<int>(mode) + 1) % 5;
  return static_cast<ChannelSortMode>(next);
}

enum class PayloadKind {
  kNone = 0,
  kProtobuf = 1,
  kExternalMemory = 2,
  kPodOrBinary = 3,
  kPod = 4,
};

inline const char* PayloadKindLabel(PayloadKind kind) {
  switch (kind) {
    case PayloadKind::kNone:
      return "NONE";
    case PayloadKind::kProtobuf:
      return "PROTOBUF";
    case PayloadKind::kExternalMemory:
      return "EXT_MEM(DMA-BUF/CUDA)";
    case PayloadKind::kPodOrBinary:
      return "POD/BINARY";
    case PayloadKind::kPod:
      return "POD";
  }
  return "NONE";
}

struct ChannelSnapshot {
  std::string channel_name;
  std::string message_type;
  std::string backend = "unknown";
  std::vector<std::string> writers;
  std::vector<std::string> readers;

  bool subscribed = false;
  bool pinned = false;
  bool paused = false;
  bool stale = false;

  double hz = 0.0;
  double bytes_per_sec = 0.0;
  uint64_t total_msgs = 0;
  uint64_t total_bytes = 0;
  uint64_t sampled_msgs = 0;
  uint64_t throttled_msgs = 0;
  uint64_t last_msg_size = 0;
  uint64_t last_msg_ns = 0;

  PayloadKind payload_kind = PayloadKind::kNone;
  uint64_t pod_type_hash = 0;
  uint64_t pod_layout_hash = 0;
  uint32_t pod_version = 0;
  std::string preview_bytes;
  uint64_t preview_orig_size = 0;
  bool preview_truncated = false;
  bool preview_sampled = false;
};

struct MonitorOverview {
  size_t total_nodes = 0;
  size_t total_channels = 0;
  size_t active_subs = 0;
  size_t pinned_subs = 0;
  size_t max_active_subs = 8;
  std::vector<ChannelSnapshot> channels;
};

namespace detail {

inline uint64_t NowMonoNs() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

// True only when all bytes of a resolved field fall inside the captured
// payload prefix (`avail` comes from TryParsePodWireHeader).
inline bool PodFieldBytesAvailable(
    const message::PodNumericField& field, size_t avail) noexcept {
  const uint64_t captured = static_cast<uint64_t>(avail);
  return field.offset <= captured &&
         static_cast<uint64_t>(field.elem_size) <= captured - field.offset;
}

inline std::string ToLowerAscii(const std::string& s) {
  std::string out = s;
  for (char& c : out) {
    c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  }
  return out;
}

inline const char* ExternalMemoryKindName(uint32_t kind) {
  using apollo::cyber::message::ExternalMemoryKind;
  switch (static_cast<ExternalMemoryKind>(kind)) {
    case ExternalMemoryKind::kDmaBufFd:
      return "DMA_BUF_FD";
    case ExternalMemoryKind::kPosixShmFd:
      return "POSIX_SHM_FD";
    case ExternalMemoryKind::kCudaIpcMemHandle:
      return "CUDA_IPC_MEM_HANDLE";
    case ExternalMemoryKind::kVulkanOpaqueFd:
      return "VULKAN_OPAQUE_FD";
    default:
      return "UNKNOWN";
  }
}

inline const char* PixelOrTensorFormatName(uint32_t fmt) {
  using apollo::cyber::message::PixelOrTensorFormat;
  switch (static_cast<PixelOrTensorFormat>(fmt)) {
    case PixelOrTensorFormat::kRawBytes:
      return "RAW_BYTES";
    case PixelOrTensorFormat::kNv12:
      return "NV12";
    case PixelOrTensorFormat::kRgb888:
      return "RGB888";
    case PixelOrTensorFormat::kBgr888:
      return "BGR888";
    case PixelOrTensorFormat::kRgba8888:
      return "RGBA8888";
    case PixelOrTensorFormat::kFp16Tensor:
      return "FP16_TENSOR";
    case PixelOrTensorFormat::kFp32Tensor:
      return "FP32_TENSOR";
    case PixelOrTensorFormat::kInt8Tensor:
      return "INT8_TENSOR";
    default:
      return "UNKNOWN";
  }
}

// Bounded ZeroCopyOutputStream to cap Protobuf TextFormat formatting memory
// so huge repeated fields cannot exhaust RAM in the TUI thread.
class BoundedStringOutputStream
    : public google::protobuf::io::ZeroCopyOutputStream {
 public:
  BoundedStringOutputStream(std::string* target, size_t max_bytes)
      : target_(target), max_bytes_(max_bytes) {}

  bool Next(void** data, int* size) override {
    if (target_->size() >= max_bytes_) {
      truncated_ = true;
      return false;
    }
    const size_t remaining = max_bytes_ - target_->size();
    const size_t chunk = std::min<size_t>(remaining, 4096);
    const size_t old_size = target_->size();
    target_->resize(old_size + chunk);
    *data = &(*target_)[old_size];
    *size = static_cast<int>(chunk);
    return true;
  }

  void BackUp(int count) override {
    if (count > 0 && static_cast<size_t>(count) <= target_->size()) {
      target_->resize(target_->size() - static_cast<size_t>(count));
    }
  }

  int64_t ByteCount() const override {
    return static_cast<int64_t>(target_->size());
  }

  bool truncated() const { return truncated_; }

 private:
  std::string* target_;
  size_t max_bytes_;
  bool truncated_ = false;
};

}  // namespace detail

inline std::string FormatByteSize(uint64_t bytes) {
  std::ostringstream oss;
  oss.imbue(std::locale::classic());
  oss << std::fixed << std::setprecision(1);
  if (bytes >= (1ull << 30)) {
    oss << (static_cast<double>(bytes) / static_cast<double>(1ull << 30))
        << " GiB";
  } else if (bytes >= (1ull << 20)) {
    oss << (static_cast<double>(bytes) / static_cast<double>(1ull << 20))
        << " MiB";
  } else if (bytes >= (1ull << 10)) {
    oss << (static_cast<double>(bytes) / static_cast<double>(1ull << 10))
        << " KiB";
  } else {
    oss << bytes << " B";
  }
  return oss.str();
}

inline std::string FormatBytesPerSec(double bps) {
  if (!std::isfinite(bps) || bps <= 0.0) return "0 B/s";
  std::ostringstream oss;
  oss.imbue(std::locale::classic());
  oss << std::fixed << std::setprecision(1);
  if (bps >= 1024.0 * 1024.0 * 1024.0) {
    oss << (bps / (1024.0 * 1024.0 * 1024.0)) << " GB/s";
  } else if (bps >= 1024.0 * 1024.0) {
    oss << (bps / (1024.0 * 1024.0)) << " MB/s";
  } else if (bps >= 1024.0) {
    oss << (bps / 1024.0) << " KB/s";
  } else {
    oss << bps << " B/s";
  }
  return oss.str();
}

enum class ExternalMemoryHeaderMatch : uint8_t {
  kNotExternalMemory = 0,
  kMatched = 1,
  kLayoutConflict = 2,
};

struct ExternalMemoryHeaderCheck {
  ExternalMemoryHeaderMatch match = ExternalMemoryHeaderMatch::kNotExternalMemory;
  std::string detail;
};

// Allocation-free classification used by hot paths and decode callers.
inline ExternalMemoryHeaderMatch ClassifyExternalMemoryDescriptorHeader(
    const apollo::cyber::message::PodWireHeader& hdr) noexcept {
  using ExtDesc = apollo::cyber::message::ExternalMemoryDescriptor;
  if (apollo::cyber::message::PodHeaderMatches<ExtDesc>(hdr)) {
    return ExternalMemoryHeaderMatch::kMatched;
  }
  const uint64_t expected_layout =
      apollo::cyber::message::PodMessageTraits<ExtDesc>::kLayoutHash;
  const bool same_type_identity =
      hdr.magic == apollo::cyber::message::kPodWireMagic &&
      hdr.version ==
          apollo::cyber::message::PodMessageTraits<ExtDesc>::kVersion &&
      hdr.type_hash ==
          apollo::cyber::message::PodMessageTraits<ExtDesc>::kTypeHash &&
      hdr.payload_size == sizeof(ExtDesc) &&
      hdr.payload_offset >= sizeof(apollo::cyber::message::PodWireHeader);
  if (same_type_identity && hdr.reserved != 0 &&
      hdr.reserved != expected_layout) {
    return ExternalMemoryHeaderMatch::kLayoutConflict;
  }
  return ExternalMemoryHeaderMatch::kNotExternalMemory;
}

inline std::string FormatExternalMemoryHeaderConflictDetail(
    const apollo::cyber::message::PodWireHeader& hdr) {
  using ExtDesc = apollo::cyber::message::ExternalMemoryDescriptor;
  const uint64_t expected_layout =
      apollo::cyber::message::PodMessageTraits<ExtDesc>::kLayoutHash;
  return "ExternalMemoryDescriptor layout hash mismatch (wire 0x" +
         apollo::cyber::message::FormatPodHexU64(hdr.reserved) +
         " vs expected 0x" +
         apollo::cyber::message::FormatPodHexU64(expected_layout) +
         ") -- refusing special decode";
}

// Single entry point for POD1 ExternalMemoryDescriptor header classification.
// Uses message::PodHeaderMatches<ExtDesc> for the fast-path identity check and
// explicitly reports a nonzero mismatched layout hash so callers can refuse
// structured/special decoding instead of falling through to schema pending.
inline ExternalMemoryHeaderCheck CheckExternalMemoryDescriptorHeader(
    const apollo::cyber::message::PodWireHeader& hdr) {
  ExternalMemoryHeaderCheck check;
  check.match = ClassifyExternalMemoryDescriptorHeader(hdr);
  if (check.match == ExternalMemoryHeaderMatch::kLayoutConflict) {
    check.detail = FormatExternalMemoryHeaderConflictDetail(hdr);
  }
  return check;
}

struct ExternalMemoryPreviewDecode {
  ExternalMemoryHeaderMatch match = ExternalMemoryHeaderMatch::kNotExternalMemory;
  bool decoded = false;
  uint64_t original_size = 0;
  apollo::cyber::message::ExternalMemoryDescriptor desc{};
};

inline uint64_t ResolvePreviewOriginalSize(const ChannelSnapshot& snap) {
  if (snap.preview_orig_size > 0) return snap.preview_orig_size;
  if (snap.last_msg_size > 0) return snap.last_msg_size;
  return static_cast<uint64_t>(snap.preview_bytes.size());
}

// Unified preview/full-frame decision for ExternalMemoryDescriptor.
// POD1-framed descriptors only need payload_offset + payload_size captured;
// trailing alignment padding may be absent from a truncated preview. The
// captured/original lengths must still be coherent, and header endianness,
// layout fingerprint and descriptor field safety are all validated.
// Legacy headerless 192-byte descriptors still require the complete frame.
inline ExternalMemoryPreviewDecode DecodeExternalMemoryPreview(
    std::string_view raw, uint64_t original_size, bool preview_truncated) {
  using ExtDesc = apollo::cyber::message::ExternalMemoryDescriptor;
  ExternalMemoryPreviewDecode result;
  result.original_size =
      original_size > 0 ? original_size : static_cast<uint64_t>(raw.size());
  if (raw.empty() ||
      static_cast<uint64_t>(raw.size()) > result.original_size) {
    return result;
  }

  apollo::cyber::message::PodWireHeader hdr{};
  size_t avail = 0;
  bool trunc = false;
  if (apollo::cyber::message::TryParsePodWireHeader(
          raw.data(), raw.size(), &hdr, &avail, &trunc)) {
    result.match = ClassifyExternalMemoryDescriptorHeader(hdr);
    if (result.match != ExternalMemoryHeaderMatch::kMatched) return result;
    if (hdr.payload_size != sizeof(ExtDesc) ||
        hdr.payload_offset < sizeof(apollo::cyber::message::PodWireHeader)) {
      return result;
    }
    const uint64_t payload_offset = hdr.payload_offset;
    const uint64_t payload_size = hdr.payload_size;
    if (payload_size > UINT64_MAX - payload_offset) return result;
    const uint64_t payload_end = payload_offset + payload_size;
    if (payload_end > result.original_size ||
        payload_end > static_cast<uint64_t>(raw.size())) {
      return result;
    }
    ExtDesc desc{};
    std::memcpy(&desc, raw.data() + payload_offset, sizeof(desc));
    if (apollo::cyber::message::ValidateExternalMemoryDescriptor(desc)) {
      result.decoded = true;
      result.desc = desc;
    }
    return result;
  }

  // Legacy headerless raw descriptor requires the complete original frame.
  if (raw.size() == sizeof(ExtDesc) &&
      result.original_size == sizeof(ExtDesc) && !preview_truncated) {
    ExtDesc desc{};
    std::memcpy(&desc, raw.data(), sizeof(desc));
    if (apollo::cyber::message::ValidateExternalMemoryDescriptor(desc)) {
      result.match = ExternalMemoryHeaderMatch::kMatched;
      result.decoded = true;
      result.desc = desc;
    }
  }
  return result;
}

inline bool TryDecodeExternalMemoryDescriptor(
    std::string_view raw,
    apollo::cyber::message::ExternalMemoryDescriptor* out) {
  if (out == nullptr) return false;
  const auto result = DecodeExternalMemoryPreview(raw, raw.size(), false);
  if (!result.decoded) return false;
  *out = result.desc;
  return true;
}

inline std::vector<std::string> FormatExternalMemoryLines(
    const apollo::cyber::message::ExternalMemoryDescriptor& desc) {
  std::vector<std::string> lines;
  lines.push_back("ExternalMemoryDescriptor (192 B zero-copy handle):");
  lines.push_back(std::string("  Kind:         ") +
                  detail::ExternalMemoryKindName(desc.kind));
  lines.push_back(std::string("  Format:       ") +
                  detail::PixelOrTensorFormatName(desc.format));
  lines.push_back("  Dimensions:   " + std::to_string(desc.width) + " x " +
                  std::to_string(desc.height) +
                  " (planes=" + std::to_string(desc.num_planes) + ")");
  lines.push_back("  Byte Size:    " + FormatByteSize(desc.byte_size) + " (" +
                  std::to_string(desc.byte_size) + " B)");
  lines.push_back("  Sequence ID:  " + std::to_string(desc.sequence_id) +
                  "   Timestamp(ns): " + std::to_string(desc.timestamp_ns));
  lines.push_back("  Producer PID: " + std::to_string(desc.producer_pid) +
                  "   Epoch: " + std::to_string(desc.producer_epoch) +
                  "   FD Token: " + std::to_string(desc.fd_token));
  std::string flag_str;
  if (desc.flags & apollo::cyber::message::kExternalMemoryFlagReadOnly) {
    flag_str += "READ_ONLY ";
  }
  if (desc.flags & apollo::cyber::message::kExternalMemoryFlagNeedsDmaSync) {
    flag_str += "NEEDS_DMA_SYNC";
  }
  if (flag_str.empty()) flag_str = "NONE";
  lines.push_back("  Flags:        " + flag_str);
  for (uint32_t i = 0;
       i < desc.num_planes &&
       i < apollo::cyber::message::kExternalMemoryMaxPlanes;
       ++i) {
    lines.push_back("  Plane[" + std::to_string(i) +
                    "]:     offset=" + std::to_string(desc.plane_offsets[i]) +
                    " stride=" + std::to_string(desc.plane_strides[i]));
  }
  return lines;
}

inline std::vector<std::string> FormatHexPreviewLines(const std::string& raw,
                                                      size_t max_bytes = 256) {
  std::vector<std::string> lines;
  const size_t n = std::min(raw.size(), max_bytes);
  const auto* bytes = reinterpret_cast<const uint8_t*>(raw.data());
  char chunk[16];
  for (size_t off = 0; off < n; off += 16) {
    std::string line;
    line.reserve(80);
    std::snprintf(chunk, sizeof(chunk), "%04zx: ", off);
    line += chunk;
    for (size_t i = 0; i < 16; ++i) {
      if (off + i < n) {
        std::snprintf(chunk, sizeof(chunk), "%02x ",
                      static_cast<unsigned>(bytes[off + i]));
        line += chunk;
      } else {
        line += "   ";
      }
      if (i == 7) line += ' ';
    }
    line += '|';
    for (size_t i = 0; i < 16 && off + i < n; ++i) {
      const unsigned char c = bytes[off + i];
      line.push_back((c >= 0x20 && c <= 0x7E) ? static_cast<char>(c) : '.');
    }
    line += '|';
    lines.push_back(std::move(line));
  }
  if (raw.size() > max_bytes) {
    lines.push_back("... (" + std::to_string(raw.size() - max_bytes) +
                    " more bytes in preview)");
  }
  return lines;
}

inline std::vector<std::string> DecodePayloadPreviewLines(
    const ChannelSnapshot& snap, size_t max_lines = 512) {
  std::vector<std::string> lines;
  const std::string sampled_note =
      snap.preview_sampled
          ? std::string(" [Sampled Zenoh preview, approximate") +
                (snap.preview_truncated ? ", truncated" : "") + "]"
          : std::string();
  auto clamp_lines = [max_lines](std::vector<std::string>* out) {
    if (max_lines == 0) {
      out->clear();
    } else if (out->size() > max_lines) {
      out->resize(max_lines);
      out->back() =
          "... (truncated at " + std::to_string(max_lines) + " lines)";
    }
  };
  if (!snap.subscribed) {
    lines.push_back("(Not subscribed -- press Enter or Space to subscribe)");
    return lines;
  }
  if (snap.total_msgs == 0) {
    lines.push_back("(Waiting for first message...)");
    return lines;
  }
  if (snap.preview_bytes.empty()) {
    lines.push_back("(Empty payload: 0 bytes)" + sampled_note);
    clamp_lines(&lines);
    return lines;
  }

  // 1. Specialized zero-copy ExternalMemoryDescriptor (raw 192B or POD1-framed).
  const auto ext_preview = DecodeExternalMemoryPreview(
      snap.preview_bytes, ResolvePreviewOriginalSize(snap),
      snap.preview_truncated);
  if (ext_preview.decoded) {
    auto ext_lines = FormatExternalMemoryLines(ext_preview.desc);
    if (!ext_lines.empty() && snap.preview_sampled) {
      ext_lines[0] += sampled_note;
    }
    clamp_lines(&ext_lines);
    return ext_lines;
  }

  // 2. Structured POD message decoding via PodSchemaRegistry (works for both
  // complete payloads and truncated Zenoh preview prefixes).
  apollo::cyber::message::PodWireHeader pod_hdr{};
  if (apollo::cyber::message::TryParsePodWireHeader(
          snap.preview_bytes.data(), snap.preview_bytes.size(), &pod_hdr)) {
    if (pod_hdr.reserved == apollo::cyber::message::kPodOpaqueLayoutHash) {
      lines.push_back(
          "[POD OPAQUE] POD v" + std::to_string(pod_hdr.version) +
          " payload (" + FormatByteSize(pod_hdr.payload_size) +
          ", type_hash=0x" +
          apollo::cyber::message::FormatPodHexU64(pod_hdr.type_hash) +
          ", layout=opaque 0x" +
          apollo::cyber::message::FormatPodHexU64(pod_hdr.reserved) +
          "): non-reflectable frame -> raw hex preview:" + sampled_note);
      auto hex_lines = FormatHexPreviewLines(snap.preview_bytes, 256);
      lines.insert(lines.end(), hex_lines.begin(), hex_lines.end());
      clamp_lines(&lines);
      return lines;
    }
    const auto ext_hdr_check = CheckExternalMemoryDescriptorHeader(pod_hdr);
    if (ext_hdr_check.match == ExternalMemoryHeaderMatch::kLayoutConflict) {
      lines.push_back("[POD LAYOUT CONFLICT] " + ext_hdr_check.detail +
                      sampled_note);
      lines.push_back("Refusing structured decode; showing raw hex fallback:");
      auto hex_lines = FormatHexPreviewLines(snap.preview_bytes, 256);
      lines.insert(lines.end(), hex_lines.begin(), hex_lines.end());
      clamp_lines(&lines);
      return lines;
    }
    auto lookup = apollo::cyber::message::PodSchemaRegistry::Instance()->Lookup(
        pod_hdr.type_hash, pod_hdr.reserved, pod_hdr.version,
        pod_hdr.payload_size, /*check_local_cache=*/true);
    apollo::cyber::message::DecodedPodMessage decoded;
    apollo::cyber::message::PodDecodeOptions opts;
    if (lookup.status == apollo::cyber::message::PodSchemaLookupStatus::kFound) {
      if (lookup.schema.fields.empty()) {
        lines.push_back(
            "POD v" + std::to_string(pod_hdr.version) + " payload (" +
            FormatByteSize(pod_hdr.payload_size) + ", type_hash=0x" +
            apollo::cyber::message::FormatPodHexU64(pod_hdr.type_hash) +
            ", schema has no usable field descriptions -> hex fallback):" +
            sampled_note);
        auto hex_lines = FormatHexPreviewLines(snap.preview_bytes, 256);
        lines.insert(lines.end(), hex_lines.begin(), hex_lines.end());
        clamp_lines(&lines);
        return lines;
      }
      apollo::cyber::message::DecodePodPayload(
          snap.preview_bytes.data(), snap.preview_bytes.size(), &lookup.schema,
          opts, &decoded);
      auto pod_lines = apollo::cyber::message::FormatDecodedPodLines(decoded);
      if (snap.preview_sampled && !pod_lines.empty()) {
        pod_lines[0] += sampled_note;
      }
      clamp_lines(&pod_lines);
      return pod_lines;
    }
    if (lookup.status ==
        apollo::cyber::message::PodSchemaLookupStatus::kConflict) {
      lines.push_back("[POD LAYOUT CONFLICT] " + lookup.conflict_detail +
                      sampled_note);
      lines.push_back("Refusing structured decode; showing raw hex fallback:");
      auto hex_lines = FormatHexPreviewLines(snap.preview_bytes, 256);
      lines.insert(lines.end(), hex_lines.begin(), hex_lines.end());
      clamp_lines(&lines);
      return lines;
    }
    // Schema not found -> fall through to hex preview with POD header note.
    lines.push_back(
        "POD v" + std::to_string(pod_hdr.version) + " payload (" +
        FormatByteSize(pod_hdr.payload_size) + ", type_hash=0x" +
        apollo::cyber::message::FormatPodHexU64(pod_hdr.type_hash) +
        ", schema unavailable -> hex fallback):" + sampled_note);
    auto hex_lines = FormatHexPreviewLines(snap.preview_bytes, 256);
    lines.insert(lines.end(), hex_lines.begin(), hex_lines.end());
    clamp_lines(&lines);
    return lines;
  }

  // 3. Protobuf reflection when message_type is declared and payload is complete.
  if (!snap.preview_truncated && !snap.message_type.empty()) {
    auto* factory = apollo::cyber::message::ProtobufFactory::Instance();
    std::unique_ptr<google::protobuf::Message> msg(
        factory->GenerateMessageByType(snap.message_type));
    if (msg && msg->ParseFromArray(snap.preview_bytes.data(),
                                   static_cast<int>(snap.preview_bytes.size()))) {
      const size_t header_lines = snap.preview_sampled ? 1u : 0u;
      if (snap.preview_sampled && max_lines > 0) {
        lines.push_back("Sampled Zenoh preview (approximate" +
                        std::string(snap.preview_truncated ? ", truncated"
                                                           : "") +
                        "):");
      }
      std::string dbg;
      detail::BoundedStringOutputStream out_stream(&dbg, 65536);
      google::protobuf::TextFormat::Printer printer;
      printer.SetTruncateStringFieldLongerThan(256);
      printer.Print(*msg, &out_stream);

      std::istringstream iss(dbg);
      std::string line;
      while (std::getline(iss, line)) {
        if (lines.size() >= max_lines) {
          lines.push_back("... (truncated at " + std::to_string(max_lines) +
                          " lines)");
          break;
        }
        lines.push_back(std::move(line));
      }
      if (out_stream.truncated() && lines.size() < max_lines) {
        lines.push_back("... (Protobuf text preview capped at 64 KiB)");
      }
      if (lines.size() == header_lines) {
        lines.push_back("(Protobuf message: all fields at default values)");
      }
      clamp_lines(&lines);
      return lines;
    }
  }

  const uint64_t display_size =
      snap.preview_orig_size > 0 ? snap.preview_orig_size : snap.last_msg_size;
  lines.push_back("Raw / POD payload preview (" + FormatByteSize(display_size) +
                  (snap.preview_truncated ? ", preview capped" : "") + "):" +
                  sampled_note);
  auto hex_lines = FormatHexPreviewLines(snap.preview_bytes, 256);
  lines.insert(lines.end(), hex_lines.begin(), hex_lines.end());
  clamp_lines(&lines);
  return lines;
}

// =============================================================================
// V11MonitorEngine: Zero-DDS + Lazy-Subscribing + Lock-Free Hot-Path Sampler
// Lock ordering (strict): sub_mtx_ -> mtx_ (NEVER hold mtx_ when locking
// preview_mtx, calling CreateNode/CreateReader/DeleteReader, or calling
// beacon_.Start()/Stop()).
// =============================================================================
class V11MonitorEngine {
 public:
  explicit V11MonitorEngine(MonitorConfig cfg = MonitorConfig{})
      : config_(cfg),
        inspector_node_name_("cyber_monitor_v11_" + std::to_string(getpid()) +
                             "_" +
                             std::to_string(detail::NowMonoNs() & 0xFFFFFu)) {
    config_.Clamp();
  }

  ~V11MonitorEngine() { Shutdown(); }

  V11MonitorEngine(const V11MonitorEngine&) = delete;
  V11MonitorEngine& operator=(const V11MonitorEngine&) = delete;

  const std::string& inspector_node_name() const {
    return inspector_node_name_;
  }
  const MonitorConfig& config() const { return config_; }

  bool AttachZenohBeacon(transport::TransportBackendPtr backend) {
    if (!backend) return false;
    std::lock_guard<std::mutex> sub_lk(sub_mtx_);
    if (shutting_down_.load(std::memory_order_acquire)) return false;

    service_discovery::TopologyNodeSnapshot self_snap;
    self_snap.node_name = inspector_node_name_;
    char host_buf[256] = {};
    if (gethostname(host_buf, sizeof(host_buf) - 1) == 0) {
      self_snap.host_name = host_buf;
    }
    self_snap.pid = static_cast<int32_t>(getpid());

    auto alive = alive_flag_;
    auto rpc_be = backend;
    const bool ok = beacon_.Start(
        std::move(backend), std::move(self_snap),
        [this, alive](const service_discovery::TopologyNodeSnapshot& snap) {
          if (!alive->load(std::memory_order_acquire)) return;
          IngestTopologySnapshot(snap);
        });
    if (ok) {
      {
        std::lock_guard<std::mutex> slk(schema_mtx_);
        schema_rpc_backend_ = std::move(rpc_be);
      }
      zenoh_attached_.store(true, std::memory_order_release);
      (void)beacon_.RequestRefresh();
    }
    return ok;
  }

  // Optionally attaches an RPC-capable backend solely for remote POD schema
  // discovery (useful when ZenohTopologyBeacon is not started).
  void SetSchemaRpcBackend(transport::TransportBackendPtr backend) {
    std::lock_guard<std::mutex> slk(schema_mtx_);
    if (schema_stop_ || shutting_down_.load(std::memory_order_acquire)) {
      return;
    }
    schema_rpc_backend_ = std::move(backend);
  }

  // Schedules an asynchronous (non-blocking) POD schema lookup across Tier 2
  // (/dev/shm local cache) and Tier 3 (Zenoh RPC `/cyber/pod_schema/v1/<hash>`).
  // Safe to call from TUI thread; never blocks on disk/network I/O.
  bool RequestPodSchemaAsync(uint64_t type_hash, uint64_t layout_hash,
                             uint32_t version = 0, uint32_t payload_size = 0) {
    const SchemaQueryKey key =
        MakeSchemaQueryKey(type_hash, layout_hash, version, payload_size);
    AsyncSchemaSnapshot snap_state;
    const bool pending = RequestPodSchemaAsyncInternal(key, &snap_state);
    return pending || snap_state.state == AsyncSchemaState::kPending;
  }

  bool IsPodSchemaPending(uint64_t type_hash, uint64_t layout_hash) const {
    if (type_hash == 0) return false;
    std::lock_guard<std::mutex> slk(schema_mtx_);
    for (const auto& key : schema_inflight_) {
      if (key.type_hash == type_hash && key.layout_hash == layout_hash) {
        return true;
      }
    }
    return false;
  }

  bool IsPodSchemaPending(uint64_t type_hash, uint64_t layout_hash,
                          uint32_t version) const {
    return IsPodSchemaPending(type_hash, layout_hash, version, 0);
  }

  bool IsPodSchemaPending(uint64_t type_hash, uint64_t layout_hash,
                          uint32_t version, uint32_t payload_size) const {
    if (type_hash == 0) return false;
    const SchemaQueryKey key =
        MakeSchemaQueryKey(type_hash, layout_hash, version, payload_size);
    std::lock_guard<std::mutex> slk(schema_mtx_);
    return schema_inflight_.count(key) != 0;
  }

  // Non-blocking structured POD decode for TUI Detail View. Checks Tier 1
  // in-memory registry immediately; if absent, triggers async Tier 2/3 fetch
  // on the background worker and returns kSchemaPending / kSchemaNotFound.
  void DecodePodDetail(const ChannelSnapshot& snap,
                       const message::PodDecodeOptions& opts,
                       message::DecodedPodMessage* out) {
    if (out == nullptr) return;
    *out = message::DecodedPodMessage{};
    if (snap.preview_bytes.empty()) return;

    message::PodWireHeader hdr{};
    size_t avail = 0;
    bool trunc = false;
    if (!message::TryParsePodWireHeader(snap.preview_bytes.data(),
                                        snap.preview_bytes.size(), &hdr, &avail,
                                        &trunc)) {
      out->status = message::PodDecodeStatus::kNotPod;
      return;
    }

    if (hdr.reserved == message::kPodOpaqueLayoutHash) {
      message::DecodePodPayload(snap.preview_bytes.data(),
                                snap.preview_bytes.size(), nullptr, opts, out);
      out->status = message::PodDecodeStatus::kSchemaNotFound;
      out->status_detail =
          "POD OPAQUE layout 0x" +
          message::FormatPodHexU64(hdr.reserved) + " (type 0x" +
          message::FormatPodHexU64(hdr.type_hash) + " v" +
          std::to_string(hdr.version) +
          "): non-reflectable frame -> raw hex fallback";
      out->rows.clear();
      out->current_values.clear();
      return;
    }

    const auto ext_hdr_check = CheckExternalMemoryDescriptorHeader(hdr);
    if (ext_hdr_check.match == ExternalMemoryHeaderMatch::kLayoutConflict) {
      message::DecodePodPayload(snap.preview_bytes.data(),
                                snap.preview_bytes.size(), nullptr, opts, out);
      out->status = message::PodDecodeStatus::kLayoutConflict;
      out->status_detail = ext_hdr_check.detail;
      out->rows.clear();
      return;
    }

    const SchemaQueryKey key = MakeSchemaQueryKey(
        hdr.type_hash, hdr.reserved, hdr.version, hdr.payload_size);
    auto* reg = message::PodSchemaRegistry::Instance();
    for (int attempt = 0; attempt < 2; ++attempt) {
      auto mem = reg->LookupInMemory(hdr.type_hash, hdr.reserved, hdr.version,
                                     hdr.payload_size);
      if (mem.status == message::PodSchemaLookupStatus::kFound) {
        if (mem.schema.fields.empty()) {
          message::DecodePodPayload(snap.preview_bytes.data(),
                                    snap.preview_bytes.size(), &mem.schema,
                                    opts, out);
          out->status = message::PodDecodeStatus::kSchemaNotFound;
          out->status_detail = "POD schema '" + mem.schema.name +
                               "' has no usable field descriptions -> hex "
                               "fallback";
          out->rows.clear();
          return;
        }
        {
          std::lock_guard<std::mutex> slk(schema_mtx_);
          schema_results_.erase(key);
        }
        message::DecodePodPayload(snap.preview_bytes.data(),
                                  snap.preview_bytes.size(), &mem.schema, opts,
                                  out);
        return;
      }
      if (mem.status == message::PodSchemaLookupStatus::kConflict) {
        // If a publisher restarted with a newer layout_hash for the same
        // type_hash, try once (subject to cooldown) to fetch the exact
        // (type_hash, layout_hash) from Tier 2/3 before staying in conflict.
        AsyncSchemaSnapshot async_state;
        (void)RequestPodSchemaAsyncInternal(key, &async_state);
        std::string detail = mem.conflict_detail;
        if (async_state.state == AsyncSchemaState::kConflict &&
            !async_state.detail.empty()) {
          detail = async_state.detail;
        }
        message::DecodePodPayload(snap.preview_bytes.data(),
                                  snap.preview_bytes.size(), nullptr, opts,
                                  out);
        out->status = message::PodDecodeStatus::kLayoutConflict;
        out->rows.clear();
        out->current_values.clear();
        if (!detail.empty()) {
          out->status_detail = detail;
        } else {
          out->status_detail =
              "POD layout conflict for type 0x" +
              message::FormatPodHexU64(hdr.type_hash) + " layout 0x" +
              message::FormatPodHexU64(hdr.reserved);
        }
        return;
      }

      AsyncSchemaSnapshot async_state;
      const bool pending = RequestPodSchemaAsyncInternal(key, &async_state);
      if (async_state.state == AsyncSchemaState::kConflict) {
        message::DecodePodPayload(snap.preview_bytes.data(),
                                  snap.preview_bytes.size(), nullptr, opts,
                                  out);
        out->status = message::PodDecodeStatus::kLayoutConflict;
        out->rows.clear();
        out->status_detail =
            !async_state.detail.empty()
                ? async_state.detail
                : ("POD layout conflict for type 0x" +
                   message::FormatPodHexU64(hdr.type_hash) + " layout 0x" +
                   message::FormatPodHexU64(hdr.reserved));
        return;
      }
      if (async_state.state == AsyncSchemaState::kNotFound) {
        message::DecodePodPayload(snap.preview_bytes.data(),
                                  snap.preview_bytes.size(), nullptr, opts,
                                  out);
        if (!async_state.detail.empty()) {
          out->status_detail = async_state.detail;
        }
        return;
      }
      if (pending || async_state.state == AsyncSchemaState::kPending) {
        message::DecodePodPayload(snap.preview_bytes.data(),
                                  snap.preview_bytes.size(), nullptr, opts,
                                  out);
        out->status = message::PodDecodeStatus::kSchemaPending;
        out->status_detail = "Discovering POD schema for 0x" +
                             message::FormatPodHexU64(hdr.type_hash) + "...";
        return;
      }
      // No queued/cooldown state: the worker may have just cached a matching
      // schema, so re-check the registry once before reporting missing.
    }
    message::DecodePodPayload(snap.preview_bytes.data(),
                              snap.preview_bytes.size(), nullptr, opts, out);
  }

  bool RequestTopologyRefresh() const {
    if (!zenoh_attached_.load(std::memory_order_acquire)) return false;
    return beacon_.RequestRefresh();
  }

  bool ZenohAttached() const {
    return zenoh_attached_.load(std::memory_order_acquire);
  }

  bool HasChannel(const std::string& channel_name) const {
    std::lock_guard<std::mutex> lk(mtx_);
    return channels_.find(channel_name) != channels_.end();
  }

  // Ingests a V11 ZenohTopologyBeacon node snapshot (replaces previous state
  // for that node cleanly so departed writers/readers disappear).
  void IngestTopologySnapshot(
      const service_discovery::TopologyNodeSnapshot& snap) {
    if (snap.node_name.empty() || IsSelfNode(snap.node_name)) return;

    std::lock_guard<std::mutex> lk(mtx_);
    auto& prev = zenoh_nodes_[snap.node_name];
    // Remove previous writer/reader associations for this node.
    for (const auto& ch : prev.writers) {
      auto it = channels_.find(ch);
      if (it != channels_.end()) it->second->writers.erase(snap.node_name);
    }
    for (const auto& ch : prev.readers) {
      auto it = channels_.find(ch);
      if (it != channels_.end()) it->second->readers.erase(snap.node_name);
    }

    // Apply updated associations.
    for (const auto& ch : snap.writers) {
      if (ch.empty()) continue;
      auto& entry = GetOrCreateChannelLocked(ch);
      entry->writers.insert(snap.node_name);
      auto bit = snap.channel_backends.find(ch);
      if (bit != snap.channel_backends.end() && !bit->second.empty()) {
        entry->backend = bit->second;
      } else if (entry->backend == "unknown") {
        entry->backend = "zenoh";
      }
    }
    for (const auto& ch : snap.readers) {
      if (ch.empty()) continue;
      auto& entry = GetOrCreateChannelLocked(ch);
      entry->readers.insert(snap.node_name);
      auto bit = snap.channel_backends.find(ch);
      if (bit != snap.channel_backends.end() && !bit->second.empty()) {
        entry->backend = bit->second;
      } else if (entry->backend == "unknown") {
        entry->backend = "zenoh";
      }
    }
    for (const auto& kv : snap.channel_backends) {
      if (kv.first.empty() || kv.second.empty()) continue;
      auto it = channels_.find(kv.first);
      if (it != channels_.end()) {
        it->second->backend = kv.second;
      }
    }
    prev = snap;
  }

  // Optional legacy DDS TopologyManager ingestion (works seamlessly alongside
  // Zenoh when CYBER_ENABLE_DDS is defined).
  void IngestLegacyRole(const apollo::cyber::proto::RoleAttributes& role,
                        bool is_writer, bool is_join) {
    const std::string& ch = role.channel_name();
    const std::string& node_name = role.node_name();
    if (ch.empty() || node_name.empty() || IsSelfNode(node_name)) return;

    std::lock_guard<std::mutex> lk(mtx_);
    if (is_join) {
      auto& entry = GetOrCreateChannelLocked(ch);
      bool inserted = false;
      if (is_writer) {
        inserted = entry->writers.insert(node_name).second;
        if (!role.message_type().empty() &&
            role.message_type() !=
                apollo::cyber::message::MessageType<
                    apollo::cyber::message::RawMessage>()) {
          entry->message_type = role.message_type();
        }
      } else {
        inserted = entry->readers.insert(node_name).second;
      }
      if (inserted) {
        ++dds_node_refs_[node_name];
      }
      if (entry->backend == "unknown") {
        entry->backend = "dds";
      }
    } else {
      auto it = channels_.find(ch);
      if (it != channels_.end()) {
        const size_t erased = is_writer ? it->second->writers.erase(node_name)
                                        : it->second->readers.erase(node_name);
        if (erased > 0) {
          auto rit = dds_node_refs_.find(node_name);
          if (rit != dds_node_refs_.end()) {
            if (rit->second <= 1) {
              dds_node_refs_.erase(rit);
            } else {
              --rit->second;
            }
          }
        }
      }
    }
  }

  void OnLegacyTopologyChange(
      const apollo::cyber::proto::ChangeMsg& change_msg) {
    if (change_msg.role_type() != apollo::cyber::proto::RoleType::ROLE_WRITER &&
        change_msg.role_type() != apollo::cyber::proto::RoleType::ROLE_READER) {
      return;
    }
    if (change_msg.operate_type() !=
            apollo::cyber::proto::OperateType::OPT_JOIN &&
        change_msg.operate_type() !=
            apollo::cyber::proto::OperateType::OPT_LEAVE) {
      return;
    }
    const bool is_join = (change_msg.operate_type() ==
                          apollo::cyber::proto::OperateType::OPT_JOIN);
    const bool is_writer = (change_msg.role_type() ==
                            apollo::cyber::proto::RoleType::ROLE_WRITER);
    IngestLegacyRole(change_msg.role_attr(), is_writer, is_join);
  }

  // Lazily attaches a single-Node RawMessage Reader to `channel_name`.
  // Returns false if `pin == true` and max_active_subs cap is reached, or if
  // Reader creation fails.
  bool AttachChannel(const std::string& channel_name, bool pin,
                     std::string* err = nullptr) {
    std::lock_guard<std::mutex> sub_lk(sub_mtx_);
    return AttachChannelLockedSub(channel_name, pin, err);
  }

  // Detaches a channel's Reader to restore zero observer effect.
  // If `force_unpin == false`, pinned channels stay active.
  void DetachChannel(const std::string& channel_name, bool force_unpin = false) {
    std::lock_guard<std::mutex> sub_lk(sub_mtx_);
    DetachChannelLockedSub(channel_name, force_unpin);
  }

  bool TogglePin(const std::string& channel_name, std::string* err = nullptr) {
    std::lock_guard<std::mutex> sub_lk(sub_mtx_);
    bool currently_pinned = false;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      auto it = channels_.find(channel_name);
      if (it != channels_.end() && it->second->reader != nullptr &&
          it->second->pinned) {
        currently_pinned = true;
      }
    }
    if (currently_pinned) {
      DetachChannelLockedSub(channel_name, /*force_unpin=*/true);
      return true;
    }
    return AttachChannelLockedSub(channel_name, /*pin=*/true, err);
  }

  void SetPaused(const std::string& channel_name, bool paused) {
    std::lock_guard<std::mutex> lk(mtx_);
    auto it = channels_.find(channel_name);
    if (it != channels_.end()) {
      it->second->runtime->paused.store(paused, std::memory_order_release);
    }
  }

  bool TogglePause(const std::string& channel_name) {
    std::lock_guard<std::mutex> lk(mtx_);
    auto it = channels_.find(channel_name);
    if (it == channels_.end()) return false;
    const bool prev =
        it->second->runtime->paused.load(std::memory_order_acquire);
    it->second->runtime->paused.store(!prev, std::memory_order_release);
    return !prev;
  }

  void ClearStats() {
    const uint64_t now = detail::NowMonoNs();
    std::vector<std::shared_ptr<ChannelRuntime>> runtimes;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      runtimes.reserve(channels_.size());
      for (auto& kv : channels_) {
        auto& rt = kv.second->runtime;
        rt->total_msgs.store(0, std::memory_order_relaxed);
        rt->total_bytes.store(0, std::memory_order_relaxed);
        rt->window_msgs.store(0, std::memory_order_relaxed);
        rt->window_bytes.store(0, std::memory_order_relaxed);
        rt->sampled_msgs.store(0, std::memory_order_relaxed);
        rt->throttled_msgs.store(0, std::memory_order_relaxed);
        rt->last_msg_size.store(0, std::memory_order_relaxed);
        rt->last_msg_ns.store(0, std::memory_order_release);
        rt->last_sample_ns.store(0, std::memory_order_relaxed);
        rt->last_is_ext_mem.store(false, std::memory_order_relaxed);
        rt->last_is_pod.store(false, std::memory_order_relaxed);
        rt->last_pod_type_hash.store(0, std::memory_order_relaxed);
        rt->last_pod_layout_hash.store(0, std::memory_order_relaxed);
        rt->last_pod_version.store(0, std::memory_order_relaxed);
        kv.second->cached_hz = 0.0;
        kv.second->cached_bps = 0.0;
        kv.second->last_rate_calc_ns = now;
        runtimes.push_back(rt);
      }
    }
    // Clear preview buffers outside mtx_ to preserve strict lock ordering.
    for (auto& rt : runtimes) {
      std::lock_guard<std::mutex> plk(rt->preview_mtx);
      rt->preview_bytes.clear();
      rt->preview_orig_size = 0;
      rt->preview_truncated = false;
      rt->preview_sample_ns = 0;
      if (rt->trend) rt->trend->ClearHistory();
    }
  }

  // Test helper: injects a synthetic message directly into the hot path.
  void InjectMessageForTest(const std::string& channel_name,
                            const std::string& payload) {
    std::shared_ptr<ChannelRuntime> rt;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      auto entry = GetOrCreateChannelLocked(channel_name);
      rt = entry->runtime;
    }
    OnRawMessageHotPath(rt, payload, config_.sample_interval_ms * 1000000ULL,
                        config_.max_preview_bytes);
  }

  // Test helper: injects an encoded preview envelope through the receiver path.
  void InjectPreviewEnvelopeForTest(const std::string& channel_name,
                                    const std::string& wire) {
    std::shared_ptr<ChannelRuntime> rt;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      auto entry = GetOrCreateChannelLocked(channel_name);
      if (config_.zenoh_preview) entry->use_preview = true;
      rt = entry->runtime;
    }
    OnPreviewMessageHotPath(rt, wire, config_.sample_interval_ms * 1000000ULL,
                            config_.max_preview_bytes);
  }

  size_t ActiveSubscriptionCount() const {
    std::lock_guard<std::mutex> lk(mtx_);
    size_t n = 0;
    for (const auto& kv : channels_) {
      if (kv.second->reader != nullptr) ++n;
    }
    return n;
  }

  MonitorOverview BuildOverviewSnapshot(const std::string& filter,
                                        ChannelSortMode sort_mode) {
    const uint64_t now_ns = detail::NowMonoNs();
    const std::string filter_lower = detail::ToLowerAscii(filter);

    MonitorOverview ov;
    ov.max_active_subs = config_.max_active_subs;

    std::vector<SchemaQueryTask> pending_schemas;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      // Union of Zenoh and legacy DDS nodes avoids double-counting hybrid nodes.
      std::unordered_set<std::string> unique_nodes;
      unique_nodes.reserve(zenoh_nodes_.size() + dds_node_refs_.size());
      for (const auto& kv : zenoh_nodes_) unique_nodes.insert(kv.first);
      for (const auto& kv : dds_node_refs_) unique_nodes.insert(kv.first);
      ov.total_nodes = unique_nodes.size();
      ov.total_channels = channels_.size();

      for (auto& kv : channels_) {
        const auto& entry = kv.second;
        if (entry->reader != nullptr) {
          ++ov.active_subs;
          if (entry->pinned) ++ov.pinned_subs;
        }

        auto snap = BuildChannelSnapshotLocked(*entry, now_ns);
        if (snap.payload_kind == PayloadKind::kPod &&
            snap.message_type.empty() && snap.pod_type_hash != 0 &&
            snap.pod_layout_hash != message::kPodOpaqueLayoutHash) {
          pending_schemas.push_back(SchemaQueryTask{
              snap.pod_type_hash, snap.pod_layout_hash, snap.pod_version, 0,
              MakeSchemaQueryKey(snap.pod_type_hash, snap.pod_layout_hash,
                                 snap.pod_version, 0)});
        }

        if (!filter_lower.empty()) {
          const bool match =
              detail::ToLowerAscii(snap.channel_name).find(filter_lower) !=
                  std::string::npos ||
              detail::ToLowerAscii(snap.backend).find(filter_lower) !=
                  std::string::npos ||
              detail::ToLowerAscii(snap.message_type).find(filter_lower) !=
                  std::string::npos;
          if (!match) continue;
        }

        ov.channels.push_back(std::move(snap));
      }
    }
    for (const auto& task : pending_schemas) {
      (void)RequestPodSchemaAsync(task.type_hash, task.layout_hash,
                                  task.version, task.payload_size);
    }

    std::sort(ov.channels.begin(), ov.channels.end(),
              [sort_mode](const ChannelSnapshot& a, const ChannelSnapshot& b) {
                switch (sort_mode) {
                  case ChannelSortMode::kHzDesc:
                    if (a.hz != b.hz) return a.hz > b.hz;
                    break;
                  case ChannelSortMode::kBandwidthDesc:
                    if (a.bytes_per_sec != b.bytes_per_sec) {
                      return a.bytes_per_sec > b.bytes_per_sec;
                    }
                    break;
                  case ChannelSortMode::kBackend:
                    if (a.backend != b.backend) return a.backend < b.backend;
                    break;
                  case ChannelSortMode::kWritersDesc:
                    if (a.writers.size() != b.writers.size()) {
                      return a.writers.size() > b.writers.size();
                    }
                    break;
                  case ChannelSortMode::kName:
                    break;
                }
                return a.channel_name < b.channel_name;
              });

    return ov;
  }

  bool BuildChannelDetail(const std::string& channel_name,
                          ChannelSnapshot* out) {
    if (out == nullptr) return false;
    const uint64_t now_ns = detail::NowMonoNs();
    std::shared_ptr<ChannelRuntime> rt;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      auto it = channels_.find(channel_name);
      if (it == channels_.end()) return false;
      *out = BuildChannelSnapshotLocked(*it->second, now_ns);
      rt = it->second->runtime;
    }
    // Copy preview bytes AFTER releasing mtx_ (no nested locks).
    if (rt) {
      std::lock_guard<std::mutex> plk(rt->preview_mtx);
      out->preview_bytes = rt->preview_bytes;
      out->preview_orig_size = rt->preview_orig_size;
      out->preview_truncated = rt->preview_truncated;
    }
    return true;
  }

  bool StartPodTrend(const std::string& channel, const std::string& path,
                     std::string* error = nullptr) {
    if (error != nullptr) error->clear();
    auto fail = [error](std::string msg) {
      if (error != nullptr) *error = std::move(msg);
      return false;
    };
    if (shutting_down_.load(std::memory_order_acquire)) {
      return fail("Monitor engine is shutting down");
    }
    if (channel.empty()) return fail("empty channel name");
    if (path.empty()) return fail("empty field path");
    std::shared_ptr<ChannelRuntime> rt;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      auto it = channels_.find(channel);
      if (it == channels_.end()) {
        return fail("channel not found: " + channel);
      }
      rt = it->second->runtime;
    }
    std::lock_guard<std::mutex> plk(rt->preview_mtx);
    if (shutting_down_.load(std::memory_order_acquire)) {
      return fail("Monitor engine is shutting down");
    }
    if (rt->preview_bytes.empty()) {
      return fail("no captured frame for channel: " + channel);
    }
    message::PodWireHeader hdr{};
    size_t avail = 0;
    if (!message::TryParsePodWireHeader(rt->preview_bytes.data(),
                                        rt->preview_bytes.size(), &hdr,
                                        &avail)) {
      return fail("captured frame is not a POD1 wire message");
    }
    if (hdr.reserved == message::kPodOpaqueLayoutHash) {
      return fail("POD OPAQUE layout frame is not trendable");
    }
    if (CheckExternalMemoryDescriptorHeader(hdr).match !=
        ExternalMemoryHeaderMatch::kNotExternalMemory) {
      return fail("ExternalMemoryDescriptor frame is not trendable");
    }
    auto* reg = message::PodSchemaRegistry::Instance();
    auto lookup = reg->LookupInMemory(hdr.type_hash, hdr.reserved, hdr.version,
                                      hdr.payload_size);
    if (lookup.status == message::PodSchemaLookupStatus::kNotFound) {
      return fail("POD schema not found in memory for type 0x" +
                  message::FormatPodHexU64(hdr.type_hash) + " layout 0x" +
                  message::FormatPodHexU64(hdr.reserved) + " v" +
                  std::to_string(hdr.version));
    }
    if (lookup.status == message::PodSchemaLookupStatus::kConflict) {
      return fail("POD schema conflict: " +
                  (lookup.conflict_detail.empty()
                       ? std::string("layout/version mismatch")
                       : lookup.conflict_detail));
    }
    message::PodNumericField field;
    std::string resolve_err;
    if (!message::ResolvePodNumericField(lookup.schema, path, &field,
                                         &resolve_err)) {
      return fail("field '" + path + "' not usable: " +
                  (resolve_err.empty() ? std::string("resolve failed")
                                       : resolve_err));
    }
    if (!field.valid || field.type_hash != hdr.type_hash ||
        field.version != hdr.version ||
        field.payload_size != hdr.payload_size || field.layout_hash == 0 ||
        field.layout_hash == message::kPodOpaqueLayoutHash) {
      return fail("resolved field does not match captured POD frame");
    }
    if (hdr.reserved != 0 && hdr.reserved != field.layout_hash) {
      return fail("resolved field layout does not match captured POD frame");
    }
    const bool legacy = (hdr.reserved == 0);
    auto state = std::make_shared<PodTrendState>(field, legacy);
    const uint64_t sample_ns =
        rt->preview_sample_ns != 0
            ? rt->preview_sample_ns
            : rt->last_sample_ns.load(std::memory_order_acquire);
    long double initial_value = 0.0L;
    if (!detail::PodFieldBytesAvailable(field, avail)) {
      state->NoteTruncated();
    } else if (!message::ReadPodNumericField(
                   field, rt->preview_bytes.data(), rt->preview_bytes.size(),
                   &initial_value, /*allow_partial_payload=*/true) ||
               !std::isfinite(initial_value)) {
      state->NoteNonFinite();
    } else if (sample_ns != 0) {
      state->AddInitial(sample_ns, initial_value);
    }
    rt->trend = std::move(state);
    return true;
  }

  void StopPodTrend(const std::string& channel) {
    std::shared_ptr<ChannelRuntime> rt;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      auto it = channels_.find(channel);
      if (it == channels_.end()) return;
      rt = it->second->runtime;
    }
    std::lock_guard<std::mutex> plk(rt->preview_mtx);
    rt->trend.reset();
  }

  bool GetPodTrend(const std::string& channel,
                   std::vector<PodTrendPoint>* out,
                   std::string* status = nullptr) const {
    if (out != nullptr) out->clear();
    if (status != nullptr) status->clear();
    std::shared_ptr<ChannelRuntime> rt;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      auto it = channels_.find(channel);
      if (it != channels_.end()) rt = it->second->runtime;
    }
    if (!rt) {
      if (status != nullptr) *status = "inactive";
      return false;
    }
    std::lock_guard<std::mutex> plk(rt->preview_mtx);
    if (!rt->trend) {
      if (status != nullptr) *status = "inactive";
      return false;
    }
    const PodTrendState& state = *rt->trend;
    if (state.Invalidated()) {
      if (status != nullptr) *status = state.InvalidStatus();
      return false;
    }
    if (out != nullptr) state.CopyPoints(out);
    if (status != nullptr) {
      *status = state.Status(rt->paused.load(std::memory_order_acquire));
    }
    return true;
  }

  void Shutdown() {
    std::lock_guard<std::mutex> sub_lk(sub_mtx_);
    shutting_down_.store(true, std::memory_order_release);
    alive_flag_->store(false, std::memory_order_release);
    zenoh_attached_.store(false, std::memory_order_release);
    // Stop async POD schema resolver before releasing backend references.
    std::thread schema_worker_to_join;
    {
      std::lock_guard<std::mutex> slk(schema_mtx_);
      schema_stop_ = true;
      schema_queue_.clear();
      schema_inflight_.clear();
      schema_results_.clear();
      schema_rpc_backend_.reset();
      if (schema_worker_.joinable()) {
        schema_worker_to_join = std::move(schema_worker_);
      }
    }
    schema_cv_.notify_all();
    if (schema_worker_to_join.joinable() &&
        schema_worker_to_join.get_id() != std::this_thread::get_id()) {
      schema_worker_to_join.join();
    }
    // Stop unconditionally so any partially-started beacon callback is drained.
    beacon_.Stop();

    struct ReaderDrop {
      std::string channel;
      std::shared_ptr<Reader<apollo::cyber::message::RawMessage>> reader;
    };
    std::vector<ReaderDrop> readers_to_drop;
    std::vector<std::shared_ptr<ChannelRuntime>> runtimes_to_clear;
    std::shared_ptr<Node> node_to_drop;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      for (auto& kv : channels_) {
        runtimes_to_clear.push_back(kv.second->runtime);
        if (kv.second->reader) {
          const std::string& reader_ch = kv.second->reader_channel.empty()
                                             ? kv.first
                                             : kv.second->reader_channel;
          readers_to_drop.push_back(
              {reader_ch, std::move(kv.second->reader)});
          kv.second->reader_channel.clear();
        }
        kv.second->pinned = false;
        kv.second->use_preview = false;
      }
      node_to_drop = std::move(shared_node_);
    }
    for (auto& rt : runtimes_to_clear) {
      std::lock_guard<std::mutex> plk(rt->preview_mtx);
      rt->trend.reset();
    }

    for (auto& item : readers_to_drop) {
      if (node_to_drop) {
        (void)node_to_drop->DeleteReader(item.channel);
      }
      if (item.reader) {
        item.reader->Shutdown();
      }
    }
    readers_to_drop.clear();
    node_to_drop.reset();
  }

 private:
  // All accesses are serialized by the owning ChannelRuntime::preview_mtx.
  struct PodTrendState {
    static constexpr size_t kCapacity = 4096;
    enum class Invalid : uint8_t {
      kNone = 0,
      kTypeHash = 1,
      kVersion = 2,
      kPayloadSize = 3,
      kLayout = 4,
      kOpaque = 5,
      kLegacy = 6,
    };

    PodTrendState(const message::PodNumericField& f, bool legacy_frame)
        : field(f), legacy_track(legacy_frame) {
      ring.resize(kCapacity);
    }

    bool Invalidated() const noexcept { return invalid_kind != Invalid::kNone; }

    void NoteTruncated() noexcept { saw_truncated = true; }

    void NoteNonFinite() noexcept { saw_nonfinite = true; }

    void AddInitial(uint64_t time_ns, long double value) noexcept {
      if (time_ns == 0 || !std::isfinite(value)) return;
      Append(time_ns, value);
    }

    void ClearHistory() noexcept {
      head = 0;
      count = 0;
      saw_truncated = false;
      saw_nonfinite = false;
      saw_invalid = false;
    }

    void CopyPoints(std::vector<PodTrendPoint>* out) const {
      out->reserve(count);
      for (size_t i = 0; i < count; ++i) {
        out->push_back(ring[(head + i) % kCapacity]);
      }
    }

    std::string InvalidStatus() const {
      switch (invalid_kind) {
        case Invalid::kTypeHash:
          return "invalidated: type_hash changed to 0x" +
                 message::FormatPodHexU64(bad_type);
        case Invalid::kVersion:
          return "invalidated: version changed to v" +
                 std::to_string(bad_version);
        case Invalid::kPayloadSize:
          return "invalidated: payload_size changed to " +
                 std::to_string(bad_size) + " B";
        case Invalid::kLayout:
          return "invalidated: layout hash changed to 0x" +
                 message::FormatPodHexU64(bad_layout);
        case Invalid::kOpaque:
          return "invalidated: opaque layout frame";
        case Invalid::kLegacy:
          return "invalidated: legacy flag changed (reserved=0 vs verified "
                 "layout)";
        default:
          return "invalidated";
      }
    }

    std::string Status(bool paused) const {
      std::string out;
      auto append = [&out](const char* s) {
        if (!out.empty()) out += "; ";
        out += s;
      };
      if (legacy_track) {
        append("LEGACY: reserved=0 (legacy frame, layout unverified)");
      }
      if (paused) append("paused");
      if (saw_truncated) append("truncated sample skipped");
      if (saw_nonfinite) append("non-finite/NaN sample skipped");
      if (saw_invalid) append("invalid sample skipped");
      return out;
    }

    void Sample(const void* wire, size_t wire_size, bool sample_truncated,
                uint64_t sample_ns) noexcept {
      if (Invalidated()) return;
      message::PodWireHeader hdr{};
      size_t avail = 0;
      if (!message::TryParsePodWireHeader(wire, wire_size, &hdr, &avail)) {
        if (sample_truncated && wire_size < sizeof(message::PodWireHeader)) {
          NoteTruncated();
        } else {
          saw_invalid = true;
        }
        return;
      }
      if (hdr.type_hash != field.type_hash) {
        bad_type = hdr.type_hash;
        MarkInvalid(Invalid::kTypeHash);
        return;
      }
      if (hdr.version != field.version) {
        bad_version = hdr.version;
        MarkInvalid(Invalid::kVersion);
        return;
      }
      if (hdr.payload_size != field.payload_size) {
        bad_size = hdr.payload_size;
        MarkInvalid(Invalid::kPayloadSize);
        return;
      }
      if (hdr.reserved == message::kPodOpaqueLayoutHash) {
        MarkInvalid(Invalid::kOpaque);
        return;
      }
      if (hdr.reserved != 0 && hdr.reserved != field.layout_hash) {
        bad_layout = hdr.reserved;
        MarkInvalid(Invalid::kLayout);
        return;
      }
      if ((hdr.reserved == 0) != legacy_track) {
        MarkInvalid(Invalid::kLegacy);
        return;
      }
      if (!detail::PodFieldBytesAvailable(field, avail)) {
        NoteTruncated();
        return;
      }
      long double value = 0.0L;
      if (!message::ReadPodNumericField(field, wire, wire_size, &value,
                                        /*allow_partial_payload=*/true) ||
          !std::isfinite(value)) {
        NoteNonFinite();
        return;
      }
      if (sample_ns == 0) return;
      Append(sample_ns, value);
    }

    void MarkInvalid(Invalid kind) noexcept {
      if (invalid_kind == Invalid::kNone) invalid_kind = kind;
    }

    void Append(uint64_t time_ns, long double value) noexcept {
      if (count != 0) {
        const size_t last = (head + count - 1) % kCapacity;
        if (time_ns <= ring[last].time_ns) return;
      }
      size_t idx = 0;
      if (count < kCapacity) {
        idx = (head + count) % kCapacity;
        ++count;
      } else {
        idx = head;
        head = (head + 1) % kCapacity;
      }
      ring[idx].time_ns = time_ns;
      ring[idx].value = value;
    }

    message::PodNumericField field;
    bool legacy_track = false;
    Invalid invalid_kind = Invalid::kNone;
    uint64_t bad_type = 0;
    uint64_t bad_layout = 0;
    uint32_t bad_version = 0;
    uint32_t bad_size = 0;
    bool saw_truncated = false;
    bool saw_nonfinite = false;
    bool saw_invalid = false;

    std::vector<PodTrendPoint> ring;
    size_t head = 0;
    size_t count = 0;
  };

  struct ChannelRuntime {
    std::atomic<uint64_t> total_msgs{0};
    std::atomic<uint64_t> total_bytes{0};
    std::atomic<uint64_t> window_msgs{0};
    std::atomic<uint64_t> window_bytes{0};
    std::atomic<uint64_t> sampled_msgs{0};
    std::atomic<uint64_t> throttled_msgs{0};
    std::atomic<uint64_t> last_msg_size{0};
    std::atomic<uint64_t> last_msg_ns{0};
    std::atomic<uint64_t> last_sample_ns{0};
    std::atomic<bool> paused{false};
    std::atomic<bool> last_is_ext_mem{false};
    std::atomic<bool> last_is_pod{false};
    std::atomic<uint64_t> last_pod_type_hash{0};
    std::atomic<uint64_t> last_pod_layout_hash{0};
    std::atomic<uint32_t> last_pod_version{0};

    mutable std::mutex preview_mtx;
    std::string preview_bytes;
    uint64_t preview_orig_size = 0;
    bool preview_truncated = false;
    uint64_t preview_sample_ns = 0;
    std::shared_ptr<PodTrendState> trend;
  };

  struct ChannelEntry {
    std::string channel_name;
    std::string message_type;
    std::string backend = "unknown";
    std::set<std::string> writers;
    std::set<std::string> readers;
    std::shared_ptr<Reader<apollo::cyber::message::RawMessage>> reader;
    std::string reader_channel;
    bool use_preview = false;
    bool pinned = false;
    double cached_hz = 0.0;
    double cached_bps = 0.0;
    uint64_t last_rate_calc_ns = 0;
    std::shared_ptr<ChannelRuntime> runtime = std::make_shared<ChannelRuntime>();
  };

  bool AttachChannelLockedSub(const std::string& channel_name, bool pin,
                              std::string* err) {
    if (channel_name.empty()) return false;
    if (shutting_down_.load(std::memory_order_acquire)) {
      if (err) *err = "Monitor engine is shutting down";
      return false;
    }

    std::shared_ptr<Node> node_to_use;
    std::shared_ptr<ChannelEntry> entry;
    bool use_preview = false;
    std::string reader_channel;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      entry = GetOrCreateChannelLocked(channel_name);
      // Explicit preview mode must not silently fall back to raw when a
      // channel is attached before topology discovery (e.g. TUI -c at start):
      // treat unknown backend as Zenoh; known non-Zenoh channels stay raw.
      const std::string backend_lower =
          detail::ToLowerAscii(entry->backend);
      use_preview = config_.zenoh_preview &&
                    (backend_lower == "zenoh" || backend_lower.empty() ||
                     backend_lower == "unknown") &&
                    !IsPreviewChannel(entry->channel_name);
      reader_channel = use_preview
                           ? transport::monitor_preview::Key(entry->channel_name)
                           : entry->channel_name;
      if (entry->reader != nullptr) {
        if (pin) entry->pinned = true;
        return true;
      }
      if (pin) {
        size_t pinned_count = 0;
        for (const auto& kv : channels_) {
          if (kv.second->reader != nullptr && kv.second->pinned) {
            ++pinned_count;
          }
        }
        if (pinned_count >= config_.max_active_subs) {
          if (err) {
            *err = "Max pinned subscriptions reached (" +
                   std::to_string(config_.max_active_subs) +
                   "); unpin one first";
          }
          return false;
        }
      }
      node_to_use = shared_node_;
    }

    // Create shared inspector Node OUTSIDE mtx_ to prevent lock-order
    // inversion with TopologyManager callbacks.
    if (!node_to_use) {
      std::shared_ptr<Node> created =
          apollo::cyber::CreateNode(inspector_node_name_);
      if (!created) {
        if (err) *err = "Failed to create shared CyberRT inspector node";
        return false;
      }
      std::lock_guard<std::mutex> lk(mtx_);
      shared_node_ = created;
      node_to_use = shared_node_;
    }

    auto rt = entry->runtime;
    const uint64_t sample_interval_ns = config_.sample_interval_ms * 1000000ULL;
    const size_t max_preview = config_.max_preview_bytes;

    using RawMsg = apollo::cyber::message::RawMessage;
    std::function<void(const std::shared_ptr<RawMsg>&)> callback;
    if (use_preview) {
      callback = [rt, sample_interval_ns, max_preview](
                     const std::shared_ptr<RawMsg>& msg) {
        if (!msg) return;
        OnPreviewMessageHotPath(rt, msg->message, sample_interval_ns,
                                max_preview);
      };
    } else {
      callback = [rt, sample_interval_ns, max_preview](
                     const std::shared_ptr<RawMsg>& msg) {
        if (!msg) return;
        OnRawMessageHotPath(rt, msg->message, sample_interval_ns, max_preview);
      };
    }
    auto reader =
        node_to_use->CreateReader<RawMsg>(reader_channel, callback);
    if (!reader) {
      if (err) {
        *err = use_preview
                   ? "Failed to subscribe to preview key: " + reader_channel
                   : "Failed to subscribe to channel: " + channel_name;
      }
      return false;
    }

    std::lock_guard<std::mutex> lk(mtx_);
    entry->reader = std::move(reader);
    entry->reader_channel = reader_channel;
    entry->use_preview = use_preview;
    entry->pinned = pin;
    entry->last_rate_calc_ns = detail::NowMonoNs();
    entry->runtime->window_msgs.store(0, std::memory_order_relaxed);
    entry->runtime->window_bytes.store(0, std::memory_order_relaxed);
    return true;
  }

  void DetachChannelLockedSub(const std::string& channel_name,
                              bool force_unpin) {
    std::shared_ptr<Reader<apollo::cyber::message::RawMessage>> old_reader;
    std::shared_ptr<Node> node_ref;
    std::shared_ptr<ChannelRuntime> trend_rt;
    std::string old_reader_channel;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      auto it = channels_.find(channel_name);
      if (it == channels_.end()) return;
      if (!force_unpin && it->second->pinned) return;
      it->second->pinned = false;
      old_reader = std::move(it->second->reader);
      old_reader_channel = it->second->reader_channel.empty()
                               ? channel_name
                               : it->second->reader_channel;
      it->second->reader_channel.clear();
      it->second->cached_hz = 0.0;
      it->second->cached_bps = 0.0;
      node_ref = shared_node_;
      trend_rt = it->second->runtime;
    }
    if (trend_rt) {
      std::lock_guard<std::mutex> plk(trend_rt->preview_mtx);
      trend_rt->trend.reset();
    }
    // Remove reader from Node::readers_ map and shut down outside mtx_ so
    // zero observer effect is restored and subsequent re-attach succeeds.
    if (old_reader) {
      if (node_ref) {
        (void)node_ref->DeleteReader(old_reader_channel);
      }
      old_reader->Shutdown();
      old_reader.reset();
    }
  }

  static bool IsPreviewChannel(std::string_view channel) {
    while (!channel.empty() && channel.front() == '/') {
      channel.remove_prefix(1);
    }
    return channel.rfind("cyber/monitor/preview/v1", 0) == 0;
  }

  bool IsSelfNode(const std::string& name) const {
    return name == inspector_node_name_;
  }

  std::shared_ptr<ChannelEntry>& GetOrCreateChannelLocked(
      const std::string& channel_name) {
    auto& ptr = channels_[channel_name];
    if (!ptr) {
      ptr = std::make_shared<ChannelEntry>();
      ptr->channel_name = channel_name;
      ptr->last_rate_calc_ns = detail::NowMonoNs();
    }
    return ptr;
  }

  // Bounded-CAS local sample admission shared by raw and preview hot paths.
  static bool TryBeginSample(const std::shared_ptr<ChannelRuntime>& rt,
                             uint64_t now_ns, uint64_t sample_interval_ns) {
    if (rt->paused.load(std::memory_order_acquire)) return false;
    uint64_t prev_sample = rt->last_sample_ns.load(std::memory_order_relaxed);
    for (int attempt = 0; attempt < 4; ++attempt) {
      if (prev_sample != 0 &&
          (now_ns <= prev_sample ||
           (now_ns - prev_sample) < sample_interval_ns)) {
        return false;
      }
      if (rt->last_sample_ns.compare_exchange_weak(
              prev_sample, now_ns, std::memory_order_acq_rel,
              std::memory_order_relaxed)) {
        return true;
      }
    }
    return false;
  }

  // Stores a bounded preview copy; truncation is always relative to original
  // payload size, never to an already-truncated prefix.
  static bool StorePreviewSample(const std::shared_ptr<ChannelRuntime>& rt,
                                 std::string_view prefix,
                                 uint64_t original_size,
                                 size_t max_preview_bytes,
                                 uint64_t sample_ns) {
    const size_t copy_len = std::min(prefix.size(), max_preview_bytes);
    const bool truncated = original_size > static_cast<uint64_t>(copy_len);
    std::unique_lock<std::mutex> lk(rt->preview_mtx, std::try_to_lock);
    if (!lk.owns_lock()) return false;
    rt->preview_bytes.assign(prefix.data(), copy_len);
    rt->preview_orig_size = original_size;
    rt->preview_truncated = truncated;
    rt->preview_sample_ns = sample_ns;
    if (rt->trend) {
      rt->trend->Sample(rt->preview_bytes.data(), copy_len, truncated,
                        sample_ns);
    }
    return true;
  }

  // Helper used by both hot-path callbacks to classify an ExternalMemory-
  // Descriptor frame with the unified preview/full-frame decision.
  static bool TryClassifyExternalMemoryPayload(
      const char* data, size_t captured_size, uint64_t original_size,
      apollo::cyber::message::ExternalMemoryDescriptor* out) {
    if (out == nullptr || data == nullptr) return false;
    const auto result = DecodeExternalMemoryPreview(
        std::string_view(data, captured_size), original_size,
        static_cast<uint64_t>(captured_size) < original_size);
    if (!result.decoded) return false;
    *out = result.desc;
    return true;
  }

  // Decodes a sampled Zenoh preview envelope and folds its delta counters
  // into the channel runtime. Malformed envelopes are rejected untouched.
  static void OnPreviewMessageHotPath(const std::shared_ptr<ChannelRuntime>& rt,
                                      const std::string& wire,
                                      uint64_t sample_interval_ns,
                                      size_t max_preview_bytes) {
    uint64_t orig_size = 0;
    uint64_t msgs = 0;
    uint64_t total_bytes = 0;
    std::string_view prefix;
    if (!transport::monitor_preview::Decode(wire, &orig_size, &msgs,
                                            &total_bytes, &prefix)) {
      return;
    }
    const uint64_t now_ns = detail::NowMonoNs();
    rt->total_msgs.fetch_add(msgs, std::memory_order_relaxed);
    rt->total_bytes.fetch_add(total_bytes, std::memory_order_relaxed);
    rt->window_msgs.fetch_add(msgs, std::memory_order_relaxed);
    rt->window_bytes.fetch_add(total_bytes, std::memory_order_relaxed);
    rt->last_msg_size.store(orig_size, std::memory_order_relaxed);

    bool is_ext_mem = false;
    bool is_pod = false;
    uint64_t pod_type_hash = 0;
    uint64_t pod_layout_hash = 0;
    uint32_t pod_version = 0;
    apollo::cyber::message::PodWireHeader pod_hdr{};
    size_t pod_avail = 0;
    bool pod_trunc = false;
    if (apollo::cyber::message::TryParsePodWireHeader(
            prefix.data(), prefix.size(), &pod_hdr, &pod_avail, &pod_trunc)) {
      apollo::cyber::message::ExternalMemoryDescriptor desc{};
      is_ext_mem = TryClassifyExternalMemoryPayload(
          prefix.data(), prefix.size(), orig_size, &desc);
      if (!is_ext_mem) {
        is_pod = true;
        pod_type_hash = pod_hdr.type_hash;
        pod_layout_hash = pod_hdr.reserved;
        pod_version = pod_hdr.version;
      }
    } else {
      apollo::cyber::message::ExternalMemoryDescriptor desc{};
      is_ext_mem = TryClassifyExternalMemoryPayload(
          prefix.data(), prefix.size(), orig_size, &desc);
    }
    rt->last_is_ext_mem.store(is_ext_mem, std::memory_order_relaxed);
    rt->last_is_pod.store(is_pod, std::memory_order_relaxed);
    if (is_pod) {
      rt->last_pod_type_hash.store(pod_type_hash, std::memory_order_relaxed);
      rt->last_pod_layout_hash.store(pod_layout_hash, std::memory_order_relaxed);
      rt->last_pod_version.store(pod_version, std::memory_order_relaxed);
    }
    rt->last_msg_ns.store(now_ns, std::memory_order_release);

    if (!TryBeginSample(rt, now_ns, sample_interval_ns) ||
        !StorePreviewSample(rt, prefix, orig_size, max_preview_bytes,
                            now_ns)) {
      rt->throttled_msgs.fetch_add(msgs, std::memory_order_relaxed);
      return;
    }
    rt->sampled_msgs.fetch_add(1, std::memory_order_relaxed);
    if (msgs > 1) {
      rt->throttled_msgs.fetch_add(msgs - 1, std::memory_order_relaxed);
    }
  }

  // Ultra-low-overhead callback executed on transport thread:
  // - Always updates lock-free atomics (~15 ns, zero contention).
  // - Throttles payload copy via atomic CAS + non-blocking try_to_lock so
  //   high-frequency producers (e.g. 1 kHz IMU or 4 MiB camera) are never
  //   blocked or copied per frame.
  static void OnRawMessageHotPath(const std::shared_ptr<ChannelRuntime>& rt,
                                  const std::string& payload,
                                  uint64_t sample_interval_ns,
                                  size_t max_preview_bytes) {
    const uint64_t now_ns = detail::NowMonoNs();
    const uint64_t sz = static_cast<uint64_t>(payload.size());
    rt->total_msgs.fetch_add(1, std::memory_order_relaxed);
    rt->total_bytes.fetch_add(sz, std::memory_order_relaxed);
    rt->window_msgs.fetch_add(1, std::memory_order_relaxed);
    rt->window_bytes.fetch_add(sz, std::memory_order_relaxed);
    rt->last_msg_size.store(sz, std::memory_order_relaxed);

    bool is_ext_mem = false;
    bool is_pod = false;
    uint64_t pod_type_hash = 0;
    uint64_t pod_layout_hash = 0;
    uint32_t pod_version = 0;
    apollo::cyber::message::PodWireHeader pod_hdr{};
    size_t pod_avail = 0;
    bool pod_trunc = false;
    if (apollo::cyber::message::TryParsePodWireHeader(
            payload.data(), payload.size(), &pod_hdr, &pod_avail, &pod_trunc)) {
      apollo::cyber::message::ExternalMemoryDescriptor desc{};
      is_ext_mem = TryClassifyExternalMemoryPayload(
          payload.data(), payload.size(), sz, &desc);
      if (!is_ext_mem) {
        is_pod = true;
        pod_type_hash = pod_hdr.type_hash;
        pod_layout_hash = pod_hdr.reserved;
        pod_version = pod_hdr.version;
      }
    } else {
      apollo::cyber::message::ExternalMemoryDescriptor desc{};
      is_ext_mem = TryClassifyExternalMemoryPayload(
          payload.data(), payload.size(), sz, &desc);
    }
    rt->last_is_ext_mem.store(is_ext_mem, std::memory_order_relaxed);
    rt->last_is_pod.store(is_pod, std::memory_order_relaxed);
    if (is_pod) {
      rt->last_pod_type_hash.store(pod_type_hash, std::memory_order_relaxed);
      rt->last_pod_layout_hash.store(pod_layout_hash, std::memory_order_relaxed);
      rt->last_pod_version.store(pod_version, std::memory_order_relaxed);
    }
    rt->last_msg_ns.store(now_ns, std::memory_order_release);

    if (!TryBeginSample(rt, now_ns, sample_interval_ns) ||
        !StorePreviewSample(rt, payload, sz, max_preview_bytes, now_ns)) {
      rt->throttled_msgs.fetch_add(1, std::memory_order_relaxed);
      return;
    }
    rt->sampled_msgs.fetch_add(1, std::memory_order_relaxed);
  }

  ChannelSnapshot BuildChannelSnapshotLocked(ChannelEntry& entry,
                                             uint64_t now_ns) const {
    ChannelSnapshot snap;
    snap.channel_name = entry.channel_name;
    snap.message_type = entry.message_type;
    snap.backend = entry.backend;
    snap.writers.assign(entry.writers.begin(), entry.writers.end());
    snap.readers.assign(entry.readers.begin(), entry.readers.end());
    snap.subscribed = (entry.reader != nullptr);
    snap.pinned = entry.pinned;
    snap.preview_sampled = entry.use_preview;

    const auto& rt = entry.runtime;
    // Acquire-load last_msg_ns first to establish happens-before with the
    // hot-path release store of relaxed counters.
    snap.last_msg_ns = rt->last_msg_ns.load(std::memory_order_acquire);
    snap.paused = rt->paused.load(std::memory_order_acquire);
    snap.total_msgs = rt->total_msgs.load(std::memory_order_relaxed);
    snap.total_bytes = rt->total_bytes.load(std::memory_order_relaxed);
    snap.sampled_msgs = rt->sampled_msgs.load(std::memory_order_relaxed);
    snap.throttled_msgs = rt->throttled_msgs.load(std::memory_order_relaxed);
    snap.last_msg_size = rt->last_msg_size.load(std::memory_order_relaxed);
    const bool is_ext_mem = rt->last_is_ext_mem.load(std::memory_order_relaxed);
    const bool is_pod = rt->last_is_pod.load(std::memory_order_relaxed);
    if (is_pod) {
      snap.pod_type_hash =
          rt->last_pod_type_hash.load(std::memory_order_relaxed);
      snap.pod_layout_hash =
          rt->last_pod_layout_hash.load(std::memory_order_relaxed);
      snap.pod_version = rt->last_pod_version.load(std::memory_order_relaxed);
      if (snap.message_type.empty() && snap.pod_type_hash != 0 &&
          snap.pod_layout_hash != message::kPodOpaqueLayoutHash) {
        const auto mem = message::PodSchemaRegistry::Instance()->LookupInMemory(
            snap.pod_type_hash, snap.pod_layout_hash, snap.pod_version, 0);
        if (mem.status == message::PodSchemaLookupStatus::kFound ||
            mem.status == message::PodSchemaLookupStatus::kConflict) {
          snap.message_type = mem.schema.name;
        }
      }
    }

    // Update windowed Hz & bandwidth every >= 500 ms (safe against dt == 0).
    if (now_ns > entry.last_rate_calc_ns) {
      const uint64_t dt_ns = now_ns - entry.last_rate_calc_ns;
      if (dt_ns >= 500000000ULL) {
        const uint64_t w_msgs =
            rt->window_msgs.exchange(0, std::memory_order_relaxed);
        const uint64_t w_bytes =
            rt->window_bytes.exchange(0, std::memory_order_relaxed);
        const double dt_sec = static_cast<double>(dt_ns) * 1e-9;
        if (dt_sec > 1e-6) {
          entry.cached_hz = static_cast<double>(w_msgs) / dt_sec;
          entry.cached_bps = static_cast<double>(w_bytes) / dt_sec;
        }
        entry.last_rate_calc_ns = now_ns;
      }
    }

    const uint64_t stale_ns = config_.stale_timeout_ms * 1000000ULL;
    if (snap.last_msg_ns == 0 ||
        (now_ns > snap.last_msg_ns && (now_ns - snap.last_msg_ns) > stale_ns)) {
      snap.stale = true;
      if (snap.last_msg_ns != 0) {
        entry.cached_hz = 0.0;
        entry.cached_bps = 0.0;
      }
    }
    snap.hz = entry.cached_hz;
    snap.bytes_per_sec = entry.cached_bps;

    if (snap.total_msgs == 0) {
      snap.payload_kind = PayloadKind::kNone;
    } else if (is_ext_mem) {
      snap.payload_kind = PayloadKind::kExternalMemory;
    } else if (is_pod) {
      snap.payload_kind = PayloadKind::kPod;
    } else if (!snap.message_type.empty()) {
      snap.payload_kind = PayloadKind::kProtobuf;
    } else {
      snap.payload_kind = PayloadKind::kPodOrBinary;
    }

    return snap;
  }

  struct SchemaQueryKey {
    uint64_t type_hash = 0;
    uint64_t layout_hash = 0;
    uint32_t version = 0;
    uint32_t payload_size = 0;
    bool operator==(const SchemaQueryKey& o) const noexcept {
      return type_hash == o.type_hash && layout_hash == o.layout_hash &&
             version == o.version && payload_size == o.payload_size;
    }
  };

  struct SchemaQueryKeyHash {
    size_t operator()(const SchemaQueryKey& k) const noexcept {
      auto mix = [](uint64_t x) {
        x ^= x >> 30;
        x *= 0xbf58476d1ce4e5b9ULL;
        x ^= x >> 27;
        x *= 0x94d049bb133111ebULL;
        x ^= x >> 31;
        return x;
      };
      uint64_t h = mix(k.type_hash);
      h ^= mix(k.layout_hash + 0x9e3779b97f4a7c15ULL);
      h ^= mix((static_cast<uint64_t>(k.version) << 32) | k.payload_size);
      return static_cast<size_t>(h);
    }
  };

  enum class AsyncSchemaState : uint8_t {
    kNone = 0,
    kPending = 1,
    kConflict = 2,
    kNotFound = 3,
  };

  struct AsyncSchemaSnapshot {
    AsyncSchemaState state = AsyncSchemaState::kNone;
    std::string detail;
  };

  struct SchemaAsyncResult {
    message::PodSchemaLookupStatus status =
        message::PodSchemaLookupStatus::kNotFound;
    std::string conflict_detail;
    uint64_t expires_ns = 0;
  };

  struct SchemaQueryTask {
    uint64_t type_hash = 0;
    uint64_t layout_hash = 0;
    uint32_t version = 0;
    uint32_t payload_size = 0;
    SchemaQueryKey key;
  };

  static SchemaQueryKey MakeSchemaQueryKey(uint64_t type_hash,
                                           uint64_t layout_hash,
                                           uint32_t version,
                                           uint32_t payload_size) noexcept {
    return SchemaQueryKey{type_hash, layout_hash, version, payload_size};
  }

  void PruneSchemaResultsLocked(uint64_t now_ns) {
    for (auto it = schema_results_.begin(); it != schema_results_.end();) {
      if (now_ns >= it->second.expires_ns) {
        it = schema_results_.erase(it);
      } else {
        ++it;
      }
    }
    while (schema_results_.size() >= 1024) {
      auto oldest = schema_results_.begin();
      for (auto it = schema_results_.begin(); it != schema_results_.end();
           ++it) {
        if (it->second.expires_ns < oldest->second.expires_ns) oldest = it;
      }
      if (oldest == schema_results_.end()) break;
      schema_results_.erase(oldest);
    }
  }

  // Single lock-protected decision point for memoized conflict/notfound
  // results, in-flight dedup and queue admission (exact key includes layout,
  // version and payload size so overview size-0 tasks cannot block detail).
  bool RequestPodSchemaAsyncInternal(const SchemaQueryKey& key,
                                     AsyncSchemaSnapshot* out) {
    if (out != nullptr) *out = AsyncSchemaSnapshot{};
    if (key.type_hash == 0 ||
        key.layout_hash == message::kPodOpaqueLayoutHash ||
        shutting_down_.load(std::memory_order_acquire)) {
      return false;
    }
    auto* reg = message::PodSchemaRegistry::Instance();
    const auto mem = reg->LookupInMemory(key.type_hash, key.layout_hash,
                                         key.version, key.payload_size);
    if (mem.status == message::PodSchemaLookupStatus::kFound) {
      std::lock_guard<std::mutex> slk(schema_mtx_);
      schema_results_.erase(key);
      return false;
    }

    const uint64_t now_ns = detail::NowMonoNs();
    std::lock_guard<std::mutex> slk(schema_mtx_);
    if (schema_stop_ || shutting_down_.load(std::memory_order_acquire)) {
      return false;
    }
    auto rit = schema_results_.find(key);
    if (rit != schema_results_.end()) {
      if (now_ns < rit->second.expires_ns) {
        if (out != nullptr) {
          out->detail = rit->second.conflict_detail;
          if (rit->second.status == message::PodSchemaLookupStatus::kConflict) {
            out->state = AsyncSchemaState::kConflict;
          } else if (rit->second.status ==
                     message::PodSchemaLookupStatus::kNotFound) {
            out->state = AsyncSchemaState::kNotFound;
          }
        }
        return false;
      }
      schema_results_.erase(rit);
    }
    if (schema_inflight_.count(key) != 0) {
      if (out != nullptr) out->state = AsyncSchemaState::kPending;
      return true;
    }
    if (schema_queue_.size() >= 128) {
      if (key.payload_size == 0) return false;
      bool evicted_overview = false;
      for (auto it = schema_queue_.begin(); it != schema_queue_.end(); ++it) {
        if (it->key.payload_size == 0) {
          schema_inflight_.erase(it->key);
          schema_queue_.erase(it);
          evicted_overview = true;
          break;
        }
      }
      if (!evicted_overview) return false;
    }
    if (schema_results_.size() >= 1024) PruneSchemaResultsLocked(now_ns);
    schema_inflight_.insert(key);
    SchemaQueryTask task{key.type_hash,         key.layout_hash,
                         key.version,           key.payload_size,
                         key};
    if (key.payload_size != 0) {
      schema_queue_.push_front(std::move(task));
    } else {
      schema_queue_.push_back(std::move(task));
    }
    if (!schema_worker_.joinable()) {
      schema_worker_ = std::thread([this]() { SchemaWorkerLoop(); });
    }
    schema_cv_.notify_one();
    if (out != nullptr) out->state = AsyncSchemaState::kPending;
    return true;
  }

  void SchemaWorkerLoop() {
    while (true) {
      SchemaQueryTask task;
      transport::TransportBackendPtr rpc_be;
      {
        std::unique_lock<std::mutex> lk(schema_mtx_);
        schema_cv_.wait(
            lk, [this]() { return schema_stop_ || !schema_queue_.empty(); });
        if (schema_stop_) return;
        task = schema_queue_.front();
        schema_queue_.pop_front();
        rpc_be = schema_rpc_backend_;
      }

      auto* reg = message::PodSchemaRegistry::Instance();
      auto res = reg->LookupLocalFile(task.type_hash, task.layout_hash,
                                      task.version, task.payload_size);
      if (res.status != message::PodSchemaLookupStatus::kFound) {
        if (rpc_be != nullptr && rpc_be->SupportsRpc()) {
          auto remote_res = reg->QueryRemote(
              rpc_be, task.type_hash, task.layout_hash, task.version,
              task.payload_size, /*timeout_ms=*/500);
          if (remote_res.status != message::PodSchemaLookupStatus::kNotFound) {
            res = std::move(remote_res);
          }
        }
        if (res.status != message::PodSchemaLookupStatus::kFound) {
          auto* tr = transport::TransportRegistry::Instance();
          if (tr != nullptr) {
            for (const auto& name : tr->ListBackends()) {
              auto be = tr->GetBackend(name);
              if (be != nullptr && be->SupportsRpc() &&
                  (rpc_be == nullptr ||
                   be->backend_id() != rpc_be->backend_id())) {
                auto remote_res = reg->QueryRemote(
                    be, task.type_hash, task.layout_hash, task.version,
                    task.payload_size, /*timeout_ms=*/500);
                if (remote_res.status !=
                    message::PodSchemaLookupStatus::kNotFound) {
                  res = std::move(remote_res);
                }
                if (res.status == message::PodSchemaLookupStatus::kFound) {
                  break;
                }
              }
            }
          }
        }
      }

      std::lock_guard<std::mutex> lk(schema_mtx_);
      schema_inflight_.erase(task.key);
      if (res.status == message::PodSchemaLookupStatus::kFound) {
        schema_results_.erase(task.key);
      } else {
        // Preserve unresolved conflict detail (disk/RPC) or not-found status
        // under the exact request key until retry/expiry; never cache another
        // layout as a valid schema. Bounded to 1024 entries.
        const uint64_t now_ns = detail::NowMonoNs();
        PruneSchemaResultsLocked(now_ns);
        SchemaAsyncResult memo;
        memo.status = res.status;
        memo.conflict_detail = std::move(res.conflict_detail);
        if (memo.conflict_detail.empty() &&
            res.status == message::PodSchemaLookupStatus::kConflict) {
          memo.conflict_detail = "POD layout conflict for type 0x" +
                                 message::FormatPodHexU64(task.type_hash) +
                                 " layout 0x" +
                                 message::FormatPodHexU64(task.layout_hash);
        }
        memo.expires_ns = now_ns + 2000000000ULL;
        schema_results_[task.key] = std::move(memo);
      }
    }
  }

  MonitorConfig config_;
  std::string inspector_node_name_;
  std::shared_ptr<std::atomic<bool>> alive_flag_ =
      std::make_shared<std::atomic<bool>>(true);
  std::atomic<bool> shutting_down_{false};
  std::atomic<bool> zenoh_attached_{false};

  mutable std::mutex sub_mtx_;
  mutable std::mutex mtx_;
  std::shared_ptr<Node> shared_node_;
  std::map<std::string, std::shared_ptr<ChannelEntry>> channels_;
  std::unordered_map<std::string, service_discovery::TopologyNodeSnapshot>
      zenoh_nodes_;
  std::unordered_map<std::string, size_t> dds_node_refs_;

  mutable std::mutex schema_mtx_;
  std::condition_variable schema_cv_;
  bool schema_stop_ = false;
  std::deque<SchemaQueryTask> schema_queue_;
  std::unordered_set<SchemaQueryKey, SchemaQueryKeyHash> schema_inflight_;
  mutable std::unordered_map<SchemaQueryKey, SchemaAsyncResult,
                             SchemaQueryKeyHash>
      schema_results_;
  transport::TransportBackendPtr schema_rpc_backend_;
  std::thread schema_worker_;

  // Declared LAST so its destructor runs FIRST, stopping callbacks before any
  // mutex or container is destroyed.
  service_discovery::ZenohTopologyBeacon beacon_;
};

}  // namespace tools
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_TOOLS_CYBER_MONITOR_MONITOR_ENGINE_H_
