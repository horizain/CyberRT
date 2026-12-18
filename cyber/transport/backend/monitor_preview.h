#ifndef CYBER_TRANSPORT_BACKEND_MONITOR_PREVIEW_H_
#define CYBER_TRANSPORT_BACKEND_MONITOR_PREVIEW_H_

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>

namespace apollo {
namespace cyber {
namespace transport {
namespace monitor_preview {

inline constexpr size_t kMaxBytes = 4096;
inline constexpr size_t kHeaderBytes = 4 + 3 * sizeof(uint64_t);

inline std::string Key(std::string_view channel) {
  std::string normalized;
  normalized.reserve(channel.size());
  bool last_slash = true;
  for (char c : channel) {
    if (c == '/') {
      if (last_slash) {
        continue;
      }
      last_slash = true;
    } else {
      last_slash = false;
    }
    normalized.push_back(c);
  }
  while (!normalized.empty() && normalized.back() == '/') {
    normalized.pop_back();
  }
  static constexpr std::string_view kPrefix = "cyber/monitor/preview/v1/";
  std::string key;
  key.reserve(kPrefix.size() + normalized.size());
  key.append(kPrefix);
  key.append(normalized);
  return key;
}

inline std::string Encode(uint64_t original_size, uint64_t messages,
                          uint64_t total_bytes, std::string_view prefix) {
  const size_t prefix_size = std::min(prefix.size(), kMaxBytes);
  std::string wire;
  wire.resize(kHeaderBytes + prefix_size);
  wire[0] = 'C';
  wire[1] = 'M';
  wire[2] = 'P';
  wire[3] = '1';
  uint64_t fields[3] = {original_size, messages, total_bytes};
  for (size_t i = 0; i < 3; ++i) {
    for (size_t b = 0; b < sizeof(uint64_t); ++b) {
      wire[4 + i * sizeof(uint64_t) + b] =
          static_cast<char>((fields[i] >> (8 * b)) & 0xffu);
    }
  }
  if (prefix_size != 0) {
    std::memcpy(wire.data() + kHeaderBytes, prefix.data(), prefix_size);
  }
  return wire;
}

inline bool Decode(std::string_view wire, uint64_t* original_size,
                   uint64_t* messages, uint64_t* total_bytes,
                   std::string_view* prefix) {
  if (wire.size() < kHeaderBytes ||
      wire[0] != 'C' || wire[1] != 'M' || wire[2] != 'P' || wire[3] != '1') {
    return false;
  }
  const size_t prefix_size = wire.size() - kHeaderBytes;
  if (prefix_size > kMaxBytes) {
    return false;
  }
  uint64_t fields[3] = {0, 0, 0};
  for (size_t i = 0; i < 3; ++i) {
    for (size_t b = 0; b < sizeof(uint64_t); ++b) {
      fields[i] |= static_cast<uint64_t>(
                       static_cast<unsigned char>(
                           wire[4 + i * sizeof(uint64_t) + b]))
                   << (8 * b);
    }
  }
  if (fields[1] == 0 || fields[2] < fields[0] ||
      static_cast<uint64_t>(prefix_size) > fields[0]) {
    return false;
  }
  if (original_size != nullptr) {
    *original_size = fields[0];
  }
  if (messages != nullptr) {
    *messages = fields[1];
  }
  if (total_bytes != nullptr) {
    *total_bytes = fields[2];
  }
  if (prefix != nullptr) {
    *prefix = wire.substr(kHeaderBytes, prefix_size);
  }
  return true;
}

}  // namespace monitor_preview
}  // namespace transport
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_TRANSPORT_BACKEND_MONITOR_PREVIEW_H_
