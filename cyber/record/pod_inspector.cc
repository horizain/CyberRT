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

#include "cyber/record/pod_inspector.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <memory>
#include <unordered_map>
#include <utility>
#include <vector>

#include "cyber/message/pod_decoder.h"
#include "cyber/message/pod_numeric.h"
#include "cyber/message/pod_schema.h"
#include "cyber/message/pod_traits.h"
#include "cyber/record/mcap_reader.h"
#include "cyber/record/pod_mcap.h"
#include "cyber/record/record_reader.h"
#include "cyber/tools/pod_trend.h"

namespace apollo {
namespace cyber {
namespace record {
namespace {

using message::PodFieldType;
using message::PodSchemaDesc;
using message::PodWireHeader;

constexpr size_t kMaxSchemaJsonBytes = 256 * 1024;
constexpr size_t kMaxPlotPoints = 4096;
constexpr size_t kMaxDetailErrors = 64;
constexpr const uint8_t kMcapMagic[8] = {0x89, 0x4D, 0x43, 0x41,
                                         0x50, 0x30, 0x0D, 0x0A};

uint32_t Swap32(uint32_t v) noexcept {
  return ((v & 0xFFu) << 24) | ((v & 0xFF00u) << 8) |
         ((v >> 8) & 0xFF00u) | ((v >> 24) & 0xFFu);
}

uint64_t HashBytes(const void* data, size_t size) noexcept {
  const auto* p = static_cast<const uint8_t*>(data);
  uint64_t h = 14695981039346656037ull;
  for (size_t i = 0; i < size; ++i) {
    h ^= static_cast<uint64_t>(p[i]);
    h *= 1099511628211ull;
  }
  return h;
}

bool EndsWithMcap(const std::string& path) {
  constexpr const char* kExt = ".mcap";
  if (path.size() < 5) return false;
  const size_t off = path.size() - 5;
  for (size_t i = 0; i < 5; ++i) {
    if (std::tolower(static_cast<unsigned char>(path[off + i])) != kExt[i]) {
      return false;
    }
  }
  return true;
}

bool ReadBoundedFile(const std::string& path, size_t max_bytes, bool no_follow,
                     std::string* out, std::string* error) {
  int flags = O_RDONLY | O_CLOEXEC | O_NONBLOCK;
  if (no_follow) flags |= O_NOFOLLOW;
  const int fd = ::open(path.c_str(), flags);
  if (fd < 0) {
    if (error) *error = std::string("open failed: ") + std::strerror(errno);
    return false;
  }
  struct stat st {};
  if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    ::close(fd);
    if (error) *error = "not a regular file";
    return false;
  }
  if (st.st_size <= 0 ||
      static_cast<uint64_t>(st.st_size) > static_cast<uint64_t>(max_bytes)) {
    ::close(fd);
    if (error) *error = "invalid file size";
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
      if (error) *error = "read failed";
      return false;
    }
  }
  ::close(fd);
  *out = std::move(buf);
  return true;
}

struct BoundSchema {
  PodSchemaDesc schema;
  bool numeric_attempted = false;
  bool numeric_ok = false;
  message::PodNumericField numeric;
  std::string numeric_error;
};

std::shared_ptr<BoundSchema> ParseBoundSchema(const std::string& json,
                                              const std::string& origin,
                                              std::string* error) {
  if (json.empty() || json.size() > kMaxSchemaJsonBytes) {
    if (error) *error = "invalid POD schema size from " + origin;
    return nullptr;
  }
  auto parsed = std::make_shared<BoundSchema>();
  if (!message::DeserializePodSchemaJson(json, &parsed->schema)) {
    if (error) *error = "invalid POD schema JSON from " + origin;
    return nullptr;
  }
  uint64_t computed_layout = 0;
  std::string verr;
  if (!message::ValidatePodFieldSchema(parsed->schema, &computed_layout,
                                       &verr)) {
    if (error) *error = "invalid POD schema from " + origin + ": " + verr;
    return nullptr;
  }
  parsed->schema.layout_hash = computed_layout;
  return parsed;
}

bool EnsureNumericField(BoundSchema* bound, const std::string& path,
                        std::string* error) {
  if (bound == nullptr) {
    if (error) *error = "missing schema";
    return false;
  }
  if (!bound->numeric_attempted) {
    bound->numeric_attempted = true;
    std::string err;
    bound->numeric_ok =
        message::ResolvePodNumericField(bound->schema, path, &bound->numeric,
                                        &err) &&
        bound->numeric.valid;
    if (!bound->numeric_ok && err.empty()) err = "invalid numeric field";
    if (!bound->numeric_ok) {
      bound->numeric_error = err.empty() ? "invalid numeric field" : err;
    }
  }
  if (!bound->numeric_ok && error) *error = bound->numeric_error;
  return bound->numeric_ok;
}

struct WireFrame {
  PodWireHeader header{};
};

// Returns true for a complete, structurally valid POD1 frame. On failure,
// *looks_like_pod is set when the payload claims the POD1 magic (e.g. a
// truncated header) so callers can distinguish malformed POD from other data.
bool ParseWireFrame(const std::string& data, WireFrame* out,
                    bool* looks_like_pod, std::string* error) noexcept {
  if (looks_like_pod) *looks_like_pod = false;
  if (error) error->clear();
  if (data.size() < sizeof(PodWireHeader)) {
    if (data.size() >= 4) {
      uint32_t magic = 0;
      std::memcpy(&magic, data.data(), sizeof(magic));
      if (magic == message::kPodWireMagic ||
          Swap32(magic) == message::kPodWireMagic) {
        if (looks_like_pod) *looks_like_pod = true;
        if (error) *error = "truncated POD1 header";
      }
    }
    return false;
  }
  size_t avail = 0;
  bool truncated = true;
  if (!message::TryParsePodWireHeader(data.data(), data.size(), &out->header,
                                      &avail, &truncated)) {
    uint32_t magic = 0;
    std::memcpy(&magic, data.data(), sizeof(magic));
    if (magic == message::kPodWireMagic ||
        Swap32(magic) == message::kPodWireMagic) {
      if (looks_like_pod) *looks_like_pod = true;
      if (error) *error = "malformed POD1 header";
    }
    return false;
  }
  if (out->header.payload_offset > data.size() ||
      out->header.payload_size > data.size() - out->header.payload_offset ||
      truncated) {
    if (looks_like_pod) *looks_like_pod = true;
    if (error) *error = "truncated POD1 payload";
    return false;
  }
  return true;
}

bool ValidateWireAgainstSchema(const WireFrame& wire, const PodSchemaDesc& s,
                               std::string* error) {
  const PodWireHeader& h = wire.header;
  if (h.reserved == message::kPodOpaqueLayoutHash) {
    if (error) {
      *error = "POD layout conflict: opaque/non-reflectable frame (type 0x" +
               message::FormatPodHexU64(h.type_hash) + ") cannot be decoded";
    }
    return false;
  }
  if (s.type_hash != h.type_hash) {
    if (error) {
      *error = "POD layout conflict: type_hash mismatch (wire 0x" +
               message::FormatPodHexU64(h.type_hash) + " vs schema 0x" +
               message::FormatPodHexU64(s.type_hash) + ")";
    }
    return false;
  }
  if (s.version != h.version) {
    if (error) {
      *error = "POD layout conflict: version mismatch (wire v" +
               std::to_string(h.version) + " vs schema v" +
               std::to_string(s.version) + ")";
    }
    return false;
  }
  if (s.size != h.payload_size) {
    if (error) {
      *error = "POD layout conflict: payload size mismatch (wire " +
               std::to_string(h.payload_size) + " B vs schema " +
               std::to_string(s.size) + " B)";
    }
    return false;
  }
  if (h.reserved != 0) {
    if (s.layout_hash == 0) {
      if (error) {
        *error = "POD layout conflict: wire layout 0x" +
                 message::FormatPodHexU64(h.reserved) +
                 " but schema has no layout fingerprint";
      }
      return false;
    }
    if (h.reserved != s.layout_hash) {
      if (error) {
        *error = "POD layout conflict: field layout fingerprint mismatch "
                 "(wire 0x" +
                 message::FormatPodHexU64(h.reserved) + " vs schema 0x" +
                 message::FormatPodHexU64(s.layout_hash) + ")";
      }
      return false;
    }
  }
  return true;
}

std::string CsvEscape(const std::string& value) {
  if (value.find_first_of(",\"\r\n") == std::string::npos) return value;
  std::string out;
  out.reserve(value.size() + 2);
  out.push_back('"');
  for (char c : value) {
    if (c == '"') out.push_back('"');
    out.push_back(c);
  }
  out.push_back('"');
  return out;
}

class ErrorSink {
 public:
  explicit ErrorSink(std::ostream* err) : err_(err) {}

  void Detail(const std::string& msg) {
    if (err_ == nullptr) return;
    if (detail_count_ < kMaxDetailErrors) {
      *err_ << msg << '\n';
      ++detail_count_;
    } else if (!suppressed_) {
      *err_ << "decode: further errors suppressed\n";
      suppressed_ = true;
    }
  }

  void Line(const std::string& msg) {
    if (err_ != nullptr) *err_ << msg << '\n';
  }

 private:
  std::ostream* err_ = nullptr;
  size_t detail_count_ = 0;
  bool suppressed_ = false;
};

struct CacheKey {
  uint64_t type_hash = 0;
  uint64_t layout_hash = 0;
  uint32_t version = 0;
  uint32_t payload_size = 0;
  bool operator==(const CacheKey& o) const noexcept {
    return type_hash == o.type_hash && layout_hash == o.layout_hash &&
           version == o.version && payload_size == o.payload_size;
  }
};

struct CacheKeyHash {
  size_t operator()(const CacheKey& k) const noexcept {
    uint64_t h = HashBytes(&k, sizeof(k));
    return static_cast<size_t>(h);
  }
};

enum class CacheStatus { kNotFound = 0, kFound = 1, kConflict = 2 };

struct CacheLookupResult {
  CacheStatus status = CacheStatus::kNotFound;
  std::shared_ptr<BoundSchema> schema;
  std::string error;
};

struct SchemaEntry {
  bool seen = false;
  std::string encoding;
  size_t data_size = 0;
  uint64_t data_hash = 0;
  bool is_pod = false;
  bool parse_ok = false;
  std::string parse_error;
  std::shared_ptr<BoundSchema> schema;
  std::string origin;
};

class McapSchemaIndex {
 public:
  explicit McapSchemaIndex(const McapStreamReader& reader) : reader_(reader) {}

  const SchemaEntry* Ensure(uint16_t id) {
    const auto sit = reader_.schemas().find(id);
    if (sit == reader_.schemas().end()) return nullptr;
    const McapSchema& s = sit->second;
    const bool pod_encoding = (s.encoding == kPodMcapSchemaEncoding);
    uint64_t hash = 0;
    if (pod_encoding) hash = HashBytes(s.data.data(), s.data.size());
    SchemaEntry& e = cache_[id];
    if (e.seen && e.encoding == s.encoding && e.data_size == s.data.size() &&
        e.data_hash == hash) {
      return &e;
    }
    e.seen = true;
    e.encoding = s.encoding;
    e.data_size = s.data.size();
    e.data_hash = hash;
    e.is_pod = pod_encoding;
    e.parse_ok = false;
    e.parse_error.clear();
    e.schema.reset();
    e.origin = "MCAP schema id " + std::to_string(id) +
               (s.name.empty() ? "" : (" (" + s.name + ")"));
    if (!pod_encoding) return &e;
    std::string err;
    e.schema = ParseBoundSchema(s.data, e.origin, &err);
    if (e.schema) {
      e.parse_ok = true;
    } else {
      e.parse_error = err;
    }
    return &e;
  }

  struct PodScan {
    std::vector<std::shared_ptr<BoundSchema>> valid;
    size_t invalid_count = 0;
    std::string first_invalid_error;
  };

  PodScan ScanPodSchemas() {
    PodScan scan;
    for (const auto& kv : reader_.schemas()) {
      const SchemaEntry* e = Ensure(kv.first);
      if (e == nullptr || !e->is_pod) continue;
      if (!e->parse_ok || !e->schema) {
        ++scan.invalid_count;
        if (scan.first_invalid_error.empty()) {
          scan.first_invalid_error = e->parse_error;
        }
        continue;
      }
      scan.valid.push_back(e->schema);
    }
    return scan;
  }

 private:
  const McapStreamReader& reader_;
  std::unordered_map<uint16_t, SchemaEntry> cache_;
};

std::shared_ptr<BoundSchema> MatchFileSchemas(
    const McapSchemaIndex::PodScan& scan, const WireFrame& wire,
    std::string* error, bool* ambiguous) {
  if (ambiguous) *ambiguous = false;
  const PodWireHeader& h = wire.header;
  std::shared_ptr<BoundSchema> chosen;
  uint64_t chosen_layout = 0;
  for (const auto& candidate : scan.valid) {
    const PodSchemaDesc& s = candidate->schema;
    if (s.type_hash != h.type_hash || s.version != h.version ||
        s.size != h.payload_size) {
      continue;
    }
    if (h.reserved != 0 && s.layout_hash != h.reserved) continue;
    if (!chosen) {
      chosen = candidate;
      chosen_layout = s.layout_hash;
      continue;
    }
    if (s.layout_hash != chosen_layout) {
      if (ambiguous) *ambiguous = true;
      if (error) {
        *error = "ambiguous embedded POD schema match for type 0x" +
                 message::FormatPodHexU64(h.type_hash) + " v" +
                 std::to_string(h.version) + " (layouts 0x" +
                 message::FormatPodHexU64(chosen_layout) + " and 0x" +
                 message::FormatPodHexU64(s.layout_hash) + ")";
      }
      return nullptr;
    }
  }
  if (!chosen) {
    if (error) {
      *error = "no embedded POD schema matches type_hash=0x" +
               message::FormatPodHexU64(h.type_hash) + " layout=0x" +
               message::FormatPodHexU64(h.reserved) + " v" +
               std::to_string(h.version) + " size=" +
               std::to_string(h.payload_size);
    }
  }
  return chosen;
}

std::string LocalCacheDir() {
  const char* env = std::getenv("CYBER_POD_SCHEMA_DIR");
  if (env != nullptr) return std::string(env);
  return "/dev/shm/cyber_pod_schemas";
}

bool SchemaCompatibleWithWire(const PodSchemaDesc& s, const WireFrame& wire,
                              std::string* conflict) {
  const PodWireHeader& h = wire.header;
  if (s.type_hash != h.type_hash) {
    if (conflict) {
      *conflict = "type_hash mismatch (wire 0x" +
                  message::FormatPodHexU64(h.type_hash) + " vs schema 0x" +
                  message::FormatPodHexU64(s.type_hash) + ")";
    }
    return false;
  }
  if (s.version != h.version) {
    if (conflict) {
      *conflict = "version mismatch (wire v" + std::to_string(h.version) +
                  " vs schema v" + std::to_string(s.version) + ")";
    }
    return false;
  }
  if (s.size != h.payload_size) {
    if (conflict) {
      *conflict = "payload size mismatch (wire " +
                  std::to_string(h.payload_size) + " B vs schema " +
                  std::to_string(s.size) + " B)";
    }
    return false;
  }
  if (h.reserved != 0) {
    if (s.layout_hash == 0) {
      if (conflict) {
        *conflict = "wire carries layout fingerprint 0x" +
                    message::FormatPodHexU64(h.reserved) +
                    " but schema has no usable fingerprint";
      }
      return false;
    }
    if (s.layout_hash != h.reserved) {
      if (conflict) {
        *conflict = "field layout fingerprint mismatch (wire 0x" +
                    message::FormatPodHexU64(h.reserved) + " vs schema 0x" +
                    message::FormatPodHexU64(s.layout_hash) + ")";
      }
      return false;
    }
  }
  return true;
}

struct LegacyChannelInfo {
  bool inspected = false;
  bool json_like = false;
  bool parse_ok = false;
  std::shared_ptr<BoundSchema> schema;
  std::string error;
};

class DecodeSession {
 public:
  explicit DecodeSession(const PodDecodeOptions& options)
      : opts_(options), err_(options.err) {}

  PodDecodeResult Run() {
    if (!Init()) return result_;
    if (is_mcap_) {
      RunMcap();
    } else {
      RunRecord();
    }
    if (!result_.fatal && opts_.format == PodDecodeFormat::kPlot) {
      FinishPlot();
    }
    if (result_.failed > 0) {
      err_.Line("decode: decoded=" + std::to_string(result_.decoded) +
                " failed=" + std::to_string(result_.failed) +
                " skipped=" + std::to_string(result_.skipped));
    }
    return result_;
  }

 private:
  bool Fatal(const std::string& message) {
    if (result_.fatal) return false;
    result_.fatal = true;
    result_.error = message;
    err_.Line("decode failed: " + message);
    return false;
  }

  void Fail(const std::string& context, const std::string& detail) {
    ++result_.failed;
    err_.Detail("decode error " + context + ": " + detail);
  }

  bool Init() {
    switch (opts_.format) {
      case PodDecodeFormat::kText:
      case PodDecodeFormat::kCsv:
      case PodDecodeFormat::kPlot:
        break;
      default:
        return Fatal("unknown output format");
    }
    if (opts_.input_file.empty()) return Fatal("missing input file");
    if ((opts_.format == PodDecodeFormat::kCsv ||
         opts_.format == PodDecodeFormat::kPlot) &&
        opts_.field.empty()) {
      return Fatal("format requires --field <PATH>");
    }
    if (opts_.format == PodDecodeFormat::kPlot &&
        opts_.channel.empty()) {
      return Fatal("plot format requires a single channel (-c TOPIC)");
    }
    if (opts_.format == PodDecodeFormat::kPlot &&
        (opts_.plot_width <= 0 || opts_.plot_height <= 0)) {
      return Fatal("invalid plot dimensions");
    }
    if (opts_.has_begin_ns && opts_.has_end_ns &&
        opts_.begin_ns > opts_.end_ns) {
      return Fatal("--begin-ns must be <= --end-ns");
    }
    if (!opts_.schema_file.empty()) {
      std::string raw;
      std::string rerr;
      if (!ReadBoundedFile(opts_.schema_file, kMaxSchemaJsonBytes,
                           /*no_follow=*/false, &raw, &rerr)) {
        return Fatal("cannot read --schema file '" + opts_.schema_file +
                     "': " + rerr);
      }
      std::string perr;
      explicit_schema_ =
          ParseBoundSchema(raw, "--schema file " + opts_.schema_file, &perr);
      if (!explicit_schema_) return Fatal(perr);
    }
    if (!ProbeInputFile()) return false;
    return true;
  }

  bool ProbeInputFile() {
    int fd = ::open(opts_.input_file.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
      return Fatal("cannot open input file '" + opts_.input_file +
                   "': " + std::strerror(errno));
    }
    struct stat st {};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
      ::close(fd);
      return Fatal("input path is not a regular file: " + opts_.input_file);
    }
    if (st.st_size <= 0) {
      ::close(fd);
      return Fatal("input file is empty: " + opts_.input_file);
    }
    uint8_t magic[8] = {};
    ssize_t got = 0;
    while (got < 8) {
      const ssize_t n = ::read(fd, magic + got, 8 - got);
      if (n > 0) {
        got += n;
      } else if (n < 0 && errno == EINTR) {
        continue;
      } else {
        break;
      }
    }
    ::close(fd);
    is_mcap_ = (got == 8 && std::memcmp(magic, kMcapMagic, 8) == 0) ||
               EndsWithMcap(opts_.input_file);
    return true;
  }

  bool TimeAllowed(uint64_t time_ns) const {
    const uint64_t begin = opts_.has_begin_ns ? opts_.begin_ns : 0;
    const uint64_t end =
        opts_.has_end_ns ? opts_.end_ns : std::numeric_limits<uint64_t>::max();
    return time_ns >= begin && time_ns <= end;
  }

  bool LimitReached() const {
    return opts_.has_limit && result_.decoded >= opts_.limit;
  }

  CacheLookupResult LookupCache(const WireFrame& wire) {
    const PodWireHeader& h = wire.header;
    CacheKey key{h.type_hash, h.reserved, h.version, h.payload_size};
    const auto cit = cache_.find(key);
    if (cit != cache_.end()) return cit->second;

    CacheLookupResult res;
    const std::string dir = LocalCacheDir();
    if (dir.empty()) {
      cache_.emplace(key, res);
      return res;
    }
    const std::string hex_type = message::FormatPodHexU64(h.type_hash);
    std::vector<std::string> candidates;
    if (h.reserved != 0 && h.reserved != message::kPodOpaqueLayoutHash) {
      candidates.push_back(dir + "/" + hex_type + "_" +
                           message::FormatPodHexU64(h.reserved) + ".json");
    }
    candidates.push_back(dir + "/" + hex_type + "_latest.json");

    bool have_conflict = false;
    CacheLookupResult conflict;
    for (const auto& path : candidates) {
      std::string raw;
      std::string rerr;
      if (!ReadBoundedFile(path, kMaxSchemaJsonBytes, /*no_follow=*/true, &raw,
                           &rerr)) {
        continue;
      }
      std::string perr;
      auto parsed = ParseBoundSchema(raw, "local cache " + path, &perr);
      if (!parsed) continue;
      const PodSchemaDesc& s = parsed->schema;
      if (s.type_hash != h.type_hash) continue;
      std::string cerr;
      if (!SchemaCompatibleWithWire(s, wire, &cerr)) {
        if (!have_conflict) {
          have_conflict = true;
          conflict.status = CacheStatus::kConflict;
          conflict.schema = parsed;
          conflict.error = "cached schema '" + s.name + "' conflict: " + cerr;
        }
        continue;
      }
      res.status = CacheStatus::kFound;
      res.schema = std::move(parsed);
      cache_.emplace(key, res);
      return res;
    }
    if (have_conflict) {
      res = std::move(conflict);
    }
    cache_.emplace(key, res);
    return res;
  }

  bool ProcessFrame(const std::string& data, const WireFrame& wire,
                    const std::shared_ptr<BoundSchema>& bound,
                    const std::string& topic, uint64_t log_ns,
                    uint64_t publish_ns) {
    const std::string context =
        "topic=" + topic + " log_time_ns=" + std::to_string(log_ns);
    std::string verr;
    if (!ValidateWireAgainstSchema(wire, bound->schema, &verr)) {
      Fail(context, verr);
      return false;
    }

    if (opts_.format == PodDecodeFormat::kText && opts_.field.empty()) {
      message::PodDecodeOptions dopts;
      message::DecodedPodMessage decoded;
      message::DecodePodPayload(data.data(), data.size(), &bound->schema,
                                dopts, &decoded);
      if (decoded.status != message::PodDecodeStatus::kOk) {
        Fail(context, decoded.status_detail.empty()
                          ? std::string("failed to decode POD payload")
                          : decoded.status_detail);
        return false;
      }
      if (opts_.out != nullptr) {
        *opts_.out << "log_time_ns=" << log_ns
                   << " publish_time_ns=" << publish_ns << " topic=" << topic
                   << "\n";
        const auto lines = message::FormatDecodedPodLines(decoded);
        for (const auto& line : lines) *opts_.out << line << "\n";
      }
      ++result_.decoded;
      return true;
    }

    std::string ferr;
    if (!EnsureNumericField(bound.get(), opts_.field, &ferr)) {
      Fail(context, "field '" + opts_.field + "': " + ferr);
      return false;
    }

    if (opts_.format == PodDecodeFormat::kPlot) {
      const uint64_t layout =
          bound->schema.layout_hash != 0 ? bound->schema.layout_hash
                                         : wire.header.reserved;
      if (!plot_layout_set_) {
        plot_layout_set_ = true;
        plot_type_hash_ = bound->schema.type_hash;
        plot_layout_hash_ = layout;
        plot_version_ = bound->schema.version;
        plot_payload_size_ = bound->schema.size;
      } else if (plot_type_hash_ != bound->schema.type_hash ||
                 plot_layout_hash_ != layout ||
                 plot_version_ != bound->schema.version ||
                 plot_payload_size_ != bound->schema.size) {
        ++result_.failed;
        Fatal("plot refuses mixed POD layouts on channel '" + topic + "'");
        return false;
      }
    }

    long double value = 0;
    if (!message::ReadPodNumericField(bound->numeric, data.data(), data.size(),
                                      &value)) {
      Fail(context, "failed to read numeric field '" + opts_.field +
                        "' (layout mismatch, truncated, or non-finite value)");
      return false;
    }

    if (opts_.format == PodDecodeFormat::kCsv) {
      if (opts_.out != nullptr) {
        if (!csv_header_written_) {
          *opts_.out << "log_time_ns,publish_time_ns,topic,field,value\n";
          csv_header_written_ = true;
        }
        *opts_.out << log_ns << ',' << publish_ns << ','
                   << CsvEscape(topic) << ',' << CsvEscape(opts_.field) << ','
                   << CsvEscape(message::FormatPodNumericValue(value)) << '\n';
      }
    } else if (opts_.format == PodDecodeFormat::kPlot) {
      tools::PodTrendPoint point{log_ns, value};
      plot_points_.push_back(point);
      if (plot_points_.size() > kMaxPlotPoints) plot_points_.pop_front();
    } else {
      if (opts_.out != nullptr) {
        *opts_.out << "log_time_ns=" << log_ns
                   << " publish_time_ns=" << publish_ns << " topic=" << topic
                   << " field=" << opts_.field << " value="
                   << message::FormatPodNumericValue(value) << "\n";
      }
    }
    ++result_.decoded;
    return true;
  }

  void ProcessMcapMessage(const McapMessage& msg, const std::string& topic_out) {
    const auto& channels = mcap_reader_->channels();
    const auto cit = channels.find(msg.channel_id);
    std::string topic = topic_out;
    const McapChannel* ch = nullptr;
    if (cit != channels.end()) {
      ch = &cit->second;
      topic = ch->topic;
    }
    if (!opts_.channel.empty() && topic != opts_.channel) {
      ++result_.skipped;
      return;
    }
    if (!TimeAllowed(msg.log_time)) {
      ++result_.skipped;
      return;
    }
    const std::string context =
        "topic=" + topic + " log_time_ns=" + std::to_string(msg.log_time);
    if (ch == nullptr) {
      Fail(context, "MCAP message references unknown channel id " +
                        std::to_string(msg.channel_id));
      return;
    }
    const bool channel_pod =
        (ch->message_encoding == kPodMcapMessageEncoding);
    const SchemaEntry* linked = nullptr;
    bool linked_missing = false;
    if (ch->schema_id != 0) {
      linked = mcap_index_->Ensure(ch->schema_id);
      if (linked == nullptr) linked_missing = true;
    }
    const bool linked_is_pod = (linked != nullptr && linked->is_pod);
    const bool linked_non_pod = (linked != nullptr && !linked->is_pod);

    WireFrame wire;
    bool looks_pod = false;
    std::string wire_err;
    const bool pod_ok =
        ParseWireFrame(msg.data, &wire, &looks_pod, &wire_err);
    if (!pod_ok) {
      if (looks_pod) {
        Fail(context, wire_err.empty() ? "malformed POD1 payload" : wire_err);
        return;
      }
      if (channel_pod || linked_is_pod || !opts_.channel.empty()) {
        Fail(context, "non-POD payload on selected POD channel");
      } else {
        ++result_.skipped;
      }
      return;
    }
    if (wire.header.reserved == message::kPodOpaqueLayoutHash) {
      Fail(context, "POD layout conflict: opaque/non-reflectable POD frame "
                    "cannot be decoded");
      return;
    }
    if (linked_missing) {
      Fail(context, "POD layout conflict: channel explicitly links missing "
                    "schema id " +
                        std::to_string(ch->schema_id));
      return;
    }
    if (linked_non_pod) {
      Fail(context, "POD layout conflict: channel explicitly links schema id " +
                        std::to_string(ch->schema_id) + " with encoding '" +
                        linked->encoding + "' (expected " +
                        kPodMcapSchemaEncoding + ")");
      return;
    }

    std::shared_ptr<BoundSchema> bound;
    if (linked != nullptr) {
      if (!linked->parse_ok || !linked->schema) {
        Fail(context, "POD schema conflict on explicit channel link: " +
                          linked->parse_error);
        return;
      }
      bound = linked->schema;
    } else {
      McapSchemaIndex::PodScan scan = mcap_index_->ScanPodSchemas();
      std::string match_err;
      bool ambiguous = false;
      bound = MatchFileSchemas(scan, wire, &match_err, &ambiguous);
      if (ambiguous) {
        Fail(context, match_err);
        return;
      }
      if (!bound) {
        if (explicit_schema_) {
          std::string verr;
          if (!ValidateWireAgainstSchema(wire, explicit_schema_->schema,
                                         &verr)) {
            Fail(context, "explicit --schema conflict: " + verr);
            return;
          }
          bound = explicit_schema_;
        } else {
          CacheLookupResult cached = LookupCache(wire);
          if (cached.status == CacheStatus::kConflict) {
            Fail(context, cached.error);
            return;
          }
          if (cached.status != CacheStatus::kFound) {
            std::string detail = "POD schema not found for type_hash=0x" +
                                 message::FormatPodHexU64(wire.header.type_hash) +
                                 " layout=0x" +
                                 message::FormatPodHexU64(wire.header.reserved) +
                                 " v" +
                                 std::to_string(wire.header.version);
            if (scan.invalid_count > 0) {
              detail += " (malformed embedded schema: " +
                        scan.first_invalid_error + ")";
            }
            Fail(context, detail);
            return;
          }
          bound = cached.schema;
        }
      }
    }
    ProcessFrame(msg.data, wire, bound, topic, msg.log_time,
                 msg.publish_time);
  }

  void RunMcap() {
    McapReadOptions ropts;
    McapStreamReader reader;
    std::string open_err;
    if (!reader.Open(opts_.input_file, ropts, &open_err)) {
      Fatal("cannot open MCAP file: " + open_err);
      return;
    }
    mcap_reader_ = &reader;
    McapSchemaIndex index(reader);
    mcap_index_ = &index;

    bool stop = LimitReached();
    while (!stop && !result_.fatal) {
      McapMessage msg;
      std::string topic_out;
      std::string read_err;
      if (!reader.ReadNextMessage(&msg, &topic_out, &read_err)) {
        if (!read_err.empty()) Fatal("MCAP read error: " + read_err);
        break;
      }
      ProcessMcapMessage(msg, topic_out);
      if (result_.fatal) break;
      if (LimitReached()) break;
    }
    mcap_index_ = nullptr;
    mcap_reader_ = nullptr;
  }

  void ProcessRecordMessage(const RecordMessage& msg) {
    if (!opts_.channel.empty() && msg.channel_name != opts_.channel) {
      ++result_.skipped;
      return;
    }
    if (!TimeAllowed(msg.time)) {
      ++result_.skipped;
      return;
    }
    const std::string& topic = msg.channel_name;
    const std::string context =
        "topic=" + topic + " log_time_ns=" + std::to_string(msg.time);

    WireFrame wire;
    bool looks_pod = false;
    std::string wire_err;
    const bool pod_ok =
        ParseWireFrame(msg.content, &wire, &looks_pod, &wire_err);
    if (!pod_ok) {
      if (looks_pod) {
        Fail(context, wire_err.empty() ? "malformed POD1 payload" : wire_err);
        return;
      }
      if (!opts_.channel.empty()) {
        Fail(context, "non-POD payload on selected POD channel");
      } else {
        ++result_.skipped;
      }
      return;
    }
    if (wire.header.reserved == message::kPodOpaqueLayoutHash) {
      Fail(context, "POD layout conflict: opaque/non-reflectable POD frame "
                    "cannot be decoded");
      return;
    }

    LegacyChannelInfo& info = legacy_channels_[topic];
    if (!info.inspected) {
      info.inspected = true;
      const std::string& desc = record_reader_->GetProtoDesc(topic);
      size_t pos = 0;
      while (pos < desc.size() &&
             std::isspace(static_cast<unsigned char>(desc[pos]))) {
        ++pos;
      }
      if (pos < desc.size() && desc[pos] == '{') {
        info.json_like = true;
        std::string perr;
        info.schema =
            ParseBoundSchema(desc, "record channel '" + topic + "'", &perr);
        info.parse_ok = (info.schema != nullptr);
        if (!info.parse_ok) info.error = perr;
      }
    }

    std::shared_ptr<BoundSchema> bound;
    if (info.json_like) {
      if (!info.parse_ok) {
        Fail(context, "POD schema conflict in record channel proto_desc: " +
                          info.error);
        return;
      }
      bound = info.schema;
    } else if (explicit_schema_) {
      std::string verr;
      if (!ValidateWireAgainstSchema(wire, explicit_schema_->schema, &verr)) {
        Fail(context, "explicit --schema conflict: " + verr);
        return;
      }
      bound = explicit_schema_;
    } else {
      CacheLookupResult cached = LookupCache(wire);
      if (cached.status == CacheStatus::kConflict) {
        Fail(context, cached.error);
      } else if (cached.status != CacheStatus::kFound) {
        Fail(context, "POD schema not found for type_hash=0x" +
                          message::FormatPodHexU64(wire.header.type_hash) +
                          " layout=0x" +
                          message::FormatPodHexU64(wire.header.reserved) +
                          " v" + std::to_string(wire.header.version) +
                          " (provide --schema or populate local schema cache)");
      } else {
        bound = cached.schema;
      }
      if (!bound) return;
    }
    ProcessFrame(msg.content, wire, bound, topic, msg.time, msg.time);
  }

  void RunRecord() {
    RecordReader reader(opts_.input_file);
    if (!reader.IsValid()) {
      Fatal("cannot open legacy record file: " + opts_.input_file);
      return;
    }
    record_reader_ = &reader;
    bool stop = LimitReached();
    while (!stop && !result_.fatal) {
      RecordMessage msg;
      if (!reader.ReadMessage(&msg)) break;
      ProcessRecordMessage(msg);
      if (result_.fatal) break;
      if (LimitReached()) break;
    }
    record_reader_ = nullptr;
  }

  void FinishPlot() {
    if (plot_points_.empty()) return;
    std::vector<tools::PodTrendPoint> points(plot_points_.begin(),
                                             plot_points_.end());
    std::stable_sort(points.begin(), points.end(),
                     [](const tools::PodTrendPoint& a,
                        const tools::PodTrendPoint& b) {
                       return a.time_ns < b.time_ns;
                     });
    const auto lines = tools::RenderPodTrend(points, opts_.plot_width,
                                             opts_.plot_height);
    if (lines.empty()) {
      Fatal("failed to render trend plot");
      return;
    }
    if (opts_.out != nullptr) {
      for (const auto& line : lines) *opts_.out << line << "\n";
    }
  }

  const PodDecodeOptions& opts_;
  ErrorSink err_;
  PodDecodeResult result_;
  bool is_mcap_ = false;
  std::shared_ptr<BoundSchema> explicit_schema_;
  std::unordered_map<CacheKey, CacheLookupResult, CacheKeyHash> cache_;
  bool csv_header_written_ = false;
  std::deque<tools::PodTrendPoint> plot_points_;
  bool plot_layout_set_ = false;
  uint64_t plot_type_hash_ = 0;
  uint64_t plot_layout_hash_ = 0;
  uint32_t plot_version_ = 0;
  uint32_t plot_payload_size_ = 0;
  McapStreamReader* mcap_reader_ = nullptr;
  McapSchemaIndex* mcap_index_ = nullptr;
  RecordReader* record_reader_ = nullptr;
  std::unordered_map<std::string, LegacyChannelInfo> legacy_channels_;
};

}  // namespace

PodDecodeResult InspectPodFile(const PodDecodeOptions& options) {
  DecodeSession session(options);
  return session.Run();
}

}  // namespace record
}  // namespace cyber
}  // namespace apollo
