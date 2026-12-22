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

#include "cyber/record/mcap_writer.h"

#include <google/protobuf/descriptor.h>
#include <google/protobuf/descriptor.pb.h>
#include <google/protobuf/message.h>
#include <lz4frame.h>
#include <zstd.h>

#ifndef _WIN32
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <limits>
#include <unordered_set>

#include "cyber/proto/proto_desc.pb.h"
#include "cyber/record/record_reader.h"

namespace apollo {
namespace cyber {
namespace record {

namespace {

constexpr uint8_t kMcapMagic[8] = {0x89, 0x4D, 0x43, 0x41,
                                   0x50, 0x30, 0x0D, 0x0A};

constexpr uint8_t kOpHeader = 0x01;
constexpr uint8_t kOpFooter = 0x02;
constexpr uint8_t kOpSchema = 0x03;
constexpr uint8_t kOpChannel = 0x04;
constexpr uint8_t kOpMessage = 0x05;
constexpr uint8_t kOpChunk = 0x06;
constexpr uint8_t kOpStatistics = 0x0B;
constexpr uint8_t kOpDataEnd = 0x0F;

// Hard upper bound on decompressed chunk size (256 MiB) to prevent OOM DoS
// from crafted/corrupted MCAP chunk headers.
constexpr uint64_t kMaxChunkUncompressedSize = 256ULL * 1024 * 1024;

const std::array<uint32_t, 256>& GetCrc32Table() {
  static const std::array<uint32_t, 256> kTable = []() {
    std::array<uint32_t, 256> t{};
    for (uint32_t i = 0; i < 256; ++i) {
      uint32_t c = i;
      for (int k = 0; k < 8; ++k) {
        c = (c & 1u) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
      }
      t[i] = c;
    }
    return t;
  }();
  return kTable;
}

void AppendU16(std::vector<uint8_t>* out, uint16_t v) {
  out->push_back(static_cast<uint8_t>(v & 0xFFu));
  out->push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
}

void AppendU32(std::vector<uint8_t>* out, uint32_t v) {
  for (int i = 0; i < 4; ++i) {
    out->push_back(static_cast<uint8_t>((v >> (i * 8)) & 0xFFu));
  }
}

void AppendU64(std::vector<uint8_t>* out, uint64_t v) {
  for (int i = 0; i < 8; ++i) {
    out->push_back(static_cast<uint8_t>((v >> (i * 8)) & 0xFFu));
  }
}

void AppendString(std::vector<uint8_t>* out, const std::string& s) {
  AppendU32(out, static_cast<uint32_t>(s.size()));
  out->insert(out->end(), s.begin(), s.end());
}

void AppendRecord(std::vector<uint8_t>* out, uint8_t opcode,
                  const std::vector<uint8_t>& body) {
  out->push_back(opcode);
  AppendU64(out, static_cast<uint64_t>(body.size()));
  out->insert(out->end(), body.begin(), body.end());
}

bool ReadU16(const uint8_t* p, std::size_t len, std::size_t* off, uint16_t* v) {
  if (len - *off < 2) return false;
  *v = static_cast<uint16_t>(p[*off]) |
       (static_cast<uint16_t>(p[*off + 1]) << 8);
  *off += 2;
  return true;
}

bool ReadU32(const uint8_t* p, std::size_t len, std::size_t* off, uint32_t* v) {
  if (len - *off < 4) return false;
  *v = static_cast<uint32_t>(p[*off]) |
       (static_cast<uint32_t>(p[*off + 1]) << 8) |
       (static_cast<uint32_t>(p[*off + 2]) << 16) |
       (static_cast<uint32_t>(p[*off + 3]) << 24);
  *off += 4;
  return true;
}

bool ReadU64(const uint8_t* p, std::size_t len, std::size_t* off, uint64_t* v) {
  if (len - *off < 8) return false;
  uint64_t acc = 0;
  for (int i = 0; i < 8; ++i) {
    acc |= static_cast<uint64_t>(p[*off + i]) << (i * 8);
  }
  *v = acc;
  *off += 8;
  return true;
}

bool ReadString(const uint8_t* p, std::size_t len, std::size_t* off,
                std::string* s) {
  uint32_t n = 0;
  if (!ReadU32(p, len, off, &n)) return false;
  if (static_cast<std::size_t>(n) > len - *off) return false;
  s->assign(reinterpret_cast<const char*>(p + *off), n);
  *off += n;
  return true;
}

constexpr int kMaxProtoDescDepth = 128;

bool CollectProtoDescFiles(const apollo::cyber::proto::ProtoDesc& desc,
                           std::unordered_set<std::string>* seen,
                           google::protobuf::FileDescriptorSet* fds,
                           int depth = 0) {
  if (depth > kMaxProtoDescDepth) {
    return false;
  }
  google::protobuf::FileDescriptorProto fdp;
  bool has_valid_fdp = false;
  if (desc.has_desc() && !desc.desc().empty()) {
    if (!fdp.ParseFromString(desc.desc()) || fdp.name().empty()) {
      return false;
    }
    if (!seen->insert(fdp.name()).second) {
      return true;  // Already visited along with its transitive deps.
    }
    has_valid_fdp = true;
  }
  for (int i = 0; i < desc.dependencies_size(); ++i) {
    if (!CollectProtoDescFiles(desc.dependencies(i), seen, fds, depth + 1)) {
      return false;
    }
  }
  if (has_valid_fdp) {
    *fds->add_file() = std::move(fdp);
  }
  return true;
}

// Convert an Apollo ProtoDesc tree into a standard Protobuf FileDescriptorSet
// (as required by the MCAP "protobuf" schema encoding for Foxglove Studio).
// Disambiguates FileDescriptorSet first (since both use field 1 wire type 2)
// using unknown fields: a ProtoDesc with dependencies populates unknown field 2
// on FileDescriptorSet and falls through to the ProtoDesc tree walker.
bool ProtoDescToFileDescriptorSet(const std::string& raw,
                                  std::string* out_fds) {
  if (raw.empty() || !out_fds) {
    return false;
  }
  google::protobuf::FileDescriptorSet direct_fds;
  if (direct_fds.ParseFromString(raw) &&
      direct_fds.GetReflection()->GetUnknownFields(direct_fds).empty() &&
      direct_fds.file_size() > 0) {
    bool all_named = true;
    for (int i = 0; i < direct_fds.file_size(); ++i) {
      if (direct_fds.file(i).name().empty()) {
        all_named = false;
        break;
      }
    }
    if (all_named) {
      *out_fds = raw;
      return true;
    }
  }
  apollo::cyber::proto::ProtoDesc root;
  if (root.ParseFromString(raw)) {
    google::protobuf::FileDescriptorSet fds;
    std::unordered_set<std::string> seen;
    if (CollectProtoDescFiles(root, &seen, &fds) && fds.file_size() > 0) {
      return fds.SerializeToString(out_fds);
    }
  }
  return false;
}

bool CollectFileDescriptorDeps(const google::protobuf::FileDescriptor* file,
                               std::unordered_set<std::string>* visited,
                               google::protobuf::FileDescriptorSet* fds,
                               int depth = 0) {
  if (file == nullptr || depth > kMaxProtoDescDepth) {
    return false;
  }
  const std::string name(file->name());
  if (name.empty()) {
    return false;
  }
  if (!visited->insert(name).second) {
    return true;
  }
  std::unordered_set<const google::protobuf::FileDescriptor*> weak_deps;
  for (int i = 0; i < file->weak_dependency_count(); ++i) {
    weak_deps.insert(file->weak_dependency(i));
  }
  for (int i = 0; i < file->dependency_count(); ++i) {
    const auto* dep = file->dependency(i);
    if (dep == nullptr || dep->is_placeholder()) {
      if (weak_deps.count(dep) > 0) continue;
      return false;
    }
    if (!CollectFileDescriptorDeps(dep, visited, fds, depth + 1)) {
      return false;
    }
  }
  file->CopyTo(fds->add_file());
  return true;
}

std::vector<uint8_t> EncodeSchemaBody(const McapSchema& schema) {
  std::vector<uint8_t> b;
  AppendU16(&b, schema.id);
  AppendString(&b, schema.name);
  AppendString(&b, schema.encoding);
  AppendString(&b, schema.data);
  return b;
}

std::vector<uint8_t> EncodeChannelBody(const McapChannel& ch) {
  std::vector<uint8_t> b;
  AppendU16(&b, ch.id);
  AppendU16(&b, ch.schema_id);
  AppendString(&b, ch.topic);
  AppendString(&b, ch.message_encoding);
  std::vector<uint8_t> meta_bytes;
  for (const auto& kv : ch.metadata) {
    AppendString(&meta_bytes, kv.first);
    AppendString(&meta_bytes, kv.second);
  }
  AppendU32(&b, static_cast<uint32_t>(meta_bytes.size()));
  b.insert(b.end(), meta_bytes.begin(), meta_bytes.end());
  return b;
}

std::vector<uint8_t> EncodeStatisticsBody(const McapStatistics& st) {
  std::vector<uint8_t> b;
  AppendU64(&b, st.message_count);
  AppendU16(&b, st.schema_count);
  AppendU32(&b, st.channel_count);
  AppendU32(&b, st.attachment_count);
  AppendU32(&b, st.metadata_count);
  AppendU32(&b, st.chunk_count);
  AppendU64(&b, st.message_start_time);
  AppendU64(&b, st.message_end_time);
  std::vector<uint8_t> map_bytes;
  for (const auto& kv : st.channel_message_counts) {
    AppendU16(&map_bytes, kv.first);
    AppendU64(&map_bytes, kv.second);
  }
  AppendU32(&b, static_cast<uint32_t>(map_bytes.size()));
  b.insert(b.end(), map_bytes.begin(), map_bytes.end());
  return b;
}

bool CompressBuffer(McapCompression comp, const std::vector<uint8_t>& in,
                    std::vector<uint8_t>* out, std::string* comp_name) {
  if (comp == McapCompression::kNone) {
    *comp_name = "";
    *out = in;
    return true;
  }
  if (comp == McapCompression::kZstd) {
    *comp_name = "zstd";
    const size_t bound = ZSTD_compressBound(in.size());
    out->resize(bound);
    const size_t rc = ZSTD_compress(out->data(), bound, in.data(), in.size(), 1);
    if (ZSTD_isError(rc)) {
      return false;
    }
    out->resize(rc);
    return true;
  }
  if (comp == McapCompression::kLz4) {
    *comp_name = "lz4";
    LZ4F_preferences_t prefs{};
    prefs.frameInfo.contentSize = in.size();
    const size_t bound = LZ4F_compressFrameBound(in.size(), &prefs);
    out->resize(bound);
    const size_t rc =
        LZ4F_compressFrame(out->data(), bound, in.data(), in.size(), &prefs);
    if (LZ4F_isError(rc)) {
      return false;
    }
    out->resize(rc);
    return true;
  }
  return false;
}

bool DecompressBuffer(const std::string& comp_name, const uint8_t* in,
                      std::size_t in_len, uint64_t expected_size_u64,
                      std::vector<uint8_t>* out) {
  if (expected_size_u64 > kMaxChunkUncompressedSize) {
    return false;
  }
  const std::size_t expected_size = static_cast<std::size_t>(expected_size_u64);
  if (comp_name.empty()) {
    if (in_len != expected_size) {
      return false;
    }
    out->assign(in, in + in_len);
    return true;
  }
  if (comp_name == "zstd") {
    out->resize(expected_size);
    const size_t rc = ZSTD_decompress(out->data(), expected_size, in, in_len);
    return !ZSTD_isError(rc) && rc == expected_size;
  }
  if (comp_name == "lz4") {
    LZ4F_dctx* dctx = nullptr;
    if (LZ4F_isError(LZ4F_createDecompressionContext(&dctx, LZ4F_VERSION))) {
      return false;
    }
    out->resize(expected_size);
    size_t src_off = 0;
    size_t dst_off = 0;
    bool ok = true;
    bool frame_done = false;
    while (src_off < in_len && dst_off <= expected_size) {
      size_t src_sz = in_len - src_off;
      size_t dst_sz = expected_size - dst_off;
      const size_t ret = LZ4F_decompress(
          dctx, out->data() + dst_off, &dst_sz, in + src_off, &src_sz, nullptr);
      if (LZ4F_isError(ret)) {
        ok = false;
        break;
      }
      src_off += src_sz;
      dst_off += dst_sz;
      if (ret == 0) {
        frame_done = true;
        break;
      }
      if (src_sz == 0 && dst_sz == 0) {
        ok = false;
        break;
      }
    }
    LZ4F_freeDecompressionContext(dctx);
    return ok && frame_done && dst_off == expected_size && src_off == in_len;
  }
  return false;
}

}  // namespace

bool SyncFileDescriptor(int fd, bool data_only) {
#ifndef _WIN32
  if (fd < 0) return false;
  int rc = 0;
  do {
    rc = data_only ? ::fdatasync(fd) : ::fsync(fd);
  } while (rc != 0 && errno == EINTR);
  return rc == 0 || errno == EINVAL || errno == EROFS;
#else
  (void)fd;
  (void)data_only;
  return true;
#endif
}

void SyncParentDirectory(const std::string& file_path) {
#ifndef _WIN32
  const std::size_t slash = file_path.find_last_of('/');
  const std::string dir =
      (slash == std::string::npos) ? "." : (slash == 0 ? "/" : file_path.substr(0, slash));
  const int dfd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (dfd >= 0) {
    (void)SyncFileDescriptor(dfd, false);
    ::close(dfd);
  }
#else
  (void)file_path;
#endif
}

uint32_t McapCrc32Update(uint32_t crc, const uint8_t* data, std::size_t len) {
  const auto& table = GetCrc32Table();
  for (std::size_t i = 0; i < len; ++i) {
    crc = table[(crc ^ data[i]) & 0xFFu] ^ (crc >> 8);
  }
  return crc;
}

uint32_t McapCrc32Final(uint32_t crc) { return crc ^ 0xFFFFFFFFu; }

McapWriter::~McapWriter() {
  if (is_open_) {
    Close();
  }
}

bool McapWriter::Open(const std::string& file_path,
                      const McapWriterOptions& options) {
  if (is_open_) {
    Close();
  }
#ifndef _WIN32
  const int fd = ::open(file_path.c_str(),
                        O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
  if (fd < 0) {
    return false;
  }
  fp_ = ::fdopen(fd, "wb");
  if (fp_ == nullptr) {
    ::close(fd);
    return false;
  }
#else
  fp_ = std::fopen(file_path.c_str(), "wb");
  if (fp_ == nullptr) {
    return false;
  }
#endif
  file_path_ = file_path;
  options_ = options;
  is_open_ = true;
  bytes_written_ = 0;
  data_crc_ = 0xFFFFFFFFu;
  summary_crc_ = 0xFFFFFFFFu;
  next_schema_id_ = 1;
  next_channel_id_ = 1;
  schemas_.clear();
  channels_.clear();
  known_channels_.clear();
  protobuf_schema_ids_.clear();
  chunk_buf_.clear();
  chunk_min_time_ = 0;
  chunk_max_time_ = 0;
  chunk_has_msg_ = false;
  stats_ = McapStatistics{};

  if (!WriteRaw(kMcapMagic, sizeof(kMcapMagic), true)) {
    std::fclose(fp_);
    fp_ = nullptr;
    is_open_ = false;
    return false;
  }

  std::vector<uint8_t> hdr;
  AppendString(&hdr, options_.profile);
  AppendString(&hdr, options_.library);
  if (!WriteRecord(kOpHeader, hdr, true)) {
    std::fclose(fp_);
    fp_ = nullptr;
    is_open_ = false;
    return false;
  }
  return true;
}

bool McapWriter::WriteRaw(const void* data, std::size_t len,
                          bool update_data_crc, bool update_summary_crc) {
  if (!is_open_ || fp_ == nullptr || std::ferror(fp_) != 0) {
    return false;
  }
  if (len == 0) {
    return true;
  }
  if (std::fwrite(data, 1, len, fp_) != len) {
    return false;
  }
  bytes_written_ += len;
  if (update_data_crc) {
    data_crc_ = McapCrc32Update(
        data_crc_, reinterpret_cast<const uint8_t*>(data), len);
  }
  if (update_summary_crc) {
    summary_crc_ = McapCrc32Update(
        summary_crc_, reinterpret_cast<const uint8_t*>(data), len);
  }
  return true;
}

bool McapWriter::WriteRecord(uint8_t opcode, const std::vector<uint8_t>& body,
                             bool update_data_crc, bool update_summary_crc) {
  uint8_t hdr[9];
  hdr[0] = opcode;
  const uint64_t n = static_cast<uint64_t>(body.size());
  for (int i = 0; i < 8; ++i) {
    hdr[1 + i] = static_cast<uint8_t>((n >> (i * 8)) & 0xFFu);
  }
  if (!WriteRaw(hdr, sizeof(hdr), update_data_crc, update_summary_crc)) {
    return false;
  }
  if (!body.empty() &&
      !WriteRaw(body.data(), body.size(), update_data_crc, update_summary_crc)) {
    return false;
  }
  return true;
}

uint16_t McapWriter::AddSchema(const std::string& name,
                               const std::string& encoding,
                               const std::string& data) {
  if (!is_open_ || next_schema_id_ == 0) {
    return 0;
  }
  McapSchema s;
  s.id = next_schema_id_;
  s.name = name;
  s.encoding = encoding;
  s.data = data;

  const auto body = EncodeSchemaBody(s);
  if (options_.chunk_size_bytes > 0) {
    AppendRecord(&chunk_buf_, kOpSchema, body);
  } else if (!WriteRecord(kOpSchema, body, true)) {
    return 0;
  }
  ++next_schema_id_;
  schemas_.push_back(std::move(s));
  stats_.schema_count = static_cast<uint16_t>(schemas_.size());
  return schemas_.back().id;
}

bool BuildProtobufFileDescriptorSet(
    const google::protobuf::Descriptor* descriptor, std::string* out_fds) {
  if (descriptor == nullptr || descriptor->file() == nullptr ||
      out_fds == nullptr) {
    return false;
  }
  google::protobuf::FileDescriptorSet fds;
  std::unordered_set<std::string> visited;
  if (!CollectFileDescriptorDeps(descriptor->file(), &visited, &fds) ||
      fds.file_size() == 0) {
    return false;
  }
  return fds.SerializeToString(out_fds);
}

bool BuildProtobufFileDescriptorSetByName(const std::string& full_type_name,
                                          std::string* out_fds) {
  if (full_type_name.empty() || out_fds == nullptr) {
    return false;
  }
  const auto* pool = google::protobuf::DescriptorPool::generated_pool();
  if (pool == nullptr) {
    return false;
  }
  const auto* desc = pool->FindMessageTypeByName(full_type_name);
  if (desc == nullptr) {
    return false;
  }
  return BuildProtobufFileDescriptorSet(desc, out_fds);
}

uint16_t McapWriter::AddProtobufSchema(
    const google::protobuf::Descriptor* descriptor) {
  if (!is_open_ || descriptor == nullptr) {
    return 0;
  }
  const std::string full_name(descriptor->full_name());
  if (full_name.empty()) {
    return 0;
  }
  auto it = protobuf_schema_ids_.find(full_name);
  if (it != protobuf_schema_ids_.end()) {
    return it->second;
  }
  std::string fds_bytes;
  if (!BuildProtobufFileDescriptorSet(descriptor, &fds_bytes)) {
    return 0;
  }
  const uint16_t sid = AddSchema(full_name, "protobuf", fds_bytes);
  if (sid != 0) {
    protobuf_schema_ids_[full_name] = sid;
  }
  return sid;
}

uint16_t McapWriter::AddProtobufSchemaByName(
    const std::string& full_type_name) {
  if (!is_open_ || full_type_name.empty()) {
    return 0;
  }
  auto it = protobuf_schema_ids_.find(full_type_name);
  if (it != protobuf_schema_ids_.end()) {
    return it->second;
  }
  const auto* pool = google::protobuf::DescriptorPool::generated_pool();
  if (pool == nullptr) {
    return 0;
  }
  return AddProtobufSchema(pool->FindMessageTypeByName(full_type_name));
}

bool McapWriter::WriteProtobufMessage(uint16_t channel_id, uint32_t sequence,
                                      uint64_t log_time, uint64_t publish_time,
                                      const google::protobuf::Message& msg) {
  if (!is_open_ || known_channels_.count(channel_id) == 0) {
    return false;
  }
  std::string serialized;
  if (!msg.SerializeToString(&serialized)) {
    return false;
  }
  return WriteMessage(channel_id, sequence, log_time, publish_time,
                      serialized.data(), serialized.size());
}

uint16_t McapWriter::AddChannel(
    const std::string& topic, const std::string& message_encoding,
    uint16_t schema_id, const std::map<std::string, std::string>& metadata) {
  if (!is_open_ || next_channel_id_ == 0) {
    return 0;
  }
  McapChannel c;
  c.id = next_channel_id_;
  c.schema_id = schema_id;
  c.topic = topic;
  c.message_encoding = message_encoding;
  c.metadata = metadata;

  const auto body = EncodeChannelBody(c);
  if (options_.chunk_size_bytes > 0) {
    AppendRecord(&chunk_buf_, kOpChannel, body);
  } else if (!WriteRecord(kOpChannel, body, true)) {
    return 0;
  }
  ++next_channel_id_;
  known_channels_[c.id] = true;
  channels_.push_back(std::move(c));
  stats_.channel_count = static_cast<uint32_t>(channels_.size());
  return channels_.back().id;
}

bool McapWriter::WriteMessage(uint16_t channel_id, uint32_t sequence,
                              uint64_t log_time, uint64_t publish_time,
                              const void* data, std::size_t size) {
  if (!is_open_ || known_channels_.count(channel_id) == 0) {
    return false;
  }
  if (data == nullptr && size > 0) {
    return false;
  }

  std::vector<uint8_t> body;
  body.reserve(22 + size);
  AppendU16(&body, channel_id);
  AppendU32(&body, sequence);
  AppendU64(&body, log_time);
  AppendU64(&body, publish_time);
  if (size > 0) {
    const auto* bytes = reinterpret_cast<const uint8_t*>(data);
    body.insert(body.end(), bytes, bytes + size);
  }

  if (stats_.message_count == 0) {
    stats_.message_start_time = log_time;
    stats_.message_end_time = log_time;
  } else {
    stats_.message_start_time = std::min(stats_.message_start_time, log_time);
    stats_.message_end_time = std::max(stats_.message_end_time, log_time);
  }
  stats_.message_count++;
  stats_.channel_message_counts[channel_id]++;

  if (options_.chunk_size_bytes > 0) {
    if (!chunk_has_msg_) {
      chunk_min_time_ = log_time;
      chunk_max_time_ = log_time;
      chunk_has_msg_ = true;
    } else {
      chunk_min_time_ = std::min(chunk_min_time_, log_time);
      chunk_max_time_ = std::max(chunk_max_time_, log_time);
    }
    AppendRecord(&chunk_buf_, kOpMessage, body);
    if (chunk_buf_.size() >= options_.chunk_size_bytes) {
      return FlushChunk();
    }
    return true;
  }

  return WriteRecord(kOpMessage, body, true);
}

bool McapWriter::FlushChunk() {
  if (chunk_buf_.empty()) {
    return true;
  }
  std::vector<uint8_t> compressed;
  std::string comp_name;
  if (!CompressBuffer(options_.compression, chunk_buf_, &compressed,
                      &comp_name)) {
    return false;
  }
  const uint32_t uncompressed_crc = McapCrc32Final(
      McapCrc32Update(0xFFFFFFFFu, chunk_buf_.data(), chunk_buf_.size()));

  std::vector<uint8_t> chunk_body;
  chunk_body.reserve(40 + comp_name.size() + compressed.size());
  AppendU64(&chunk_body, chunk_has_msg_ ? chunk_min_time_ : 0);
  AppendU64(&chunk_body, chunk_has_msg_ ? chunk_max_time_ : 0);
  AppendU64(&chunk_body, static_cast<uint64_t>(chunk_buf_.size()));
  AppendU32(&chunk_body, uncompressed_crc);
  AppendString(&chunk_body, comp_name);
  AppendU64(&chunk_body, static_cast<uint64_t>(compressed.size()));
  chunk_body.insert(chunk_body.end(), compressed.begin(), compressed.end());

  if (!WriteRecord(kOpChunk, chunk_body, true)) {
    return false;
  }
  if (options_.fsync_on_chunk && fp_ != nullptr) {
    if (std::fflush(fp_) != 0 ||
        !SyncFileDescriptor(::fileno(fp_), /*data_only=*/true)) {
      return false;
    }
  }
  stats_.chunk_count++;
  chunk_buf_.clear();
  chunk_min_time_ = 0;
  chunk_max_time_ = 0;
  chunk_has_msg_ = false;
  return true;
}

bool McapWriter::Close() {
  if (!is_open_) {
    return true;
  }
  bool ok = FlushChunk();

  // Write DataEnd with CRC of data section (bytes [0 .. DataEnd start)).
  if (ok) {
    const uint32_t final_data_crc = McapCrc32Final(data_crc_);
    std::vector<uint8_t> data_end;
    AppendU32(&data_end, final_data_crc);
    ok = WriteRecord(kOpDataEnd, data_end, false);
  }

  // Summary section: Schemas, Channels, Statistics.
  const uint64_t summary_start = bytes_written_;
  summary_crc_ = 0xFFFFFFFFu;
  if (ok) {
    for (const auto& s : schemas_) {
      if (!WriteRecord(kOpSchema, EncodeSchemaBody(s), false, true)) {
        ok = false;
        break;
      }
    }
  }
  if (ok) {
    for (const auto& c : channels_) {
      if (!WriteRecord(kOpChannel, EncodeChannelBody(c), false, true)) {
        ok = false;
        break;
      }
    }
  }
  if (ok) {
    ok = WriteRecord(kOpStatistics, EncodeStatisticsBody(stats_), false, true);
  }

  // Footer: summary_start (8B) + summary_offset_start (8B = 0) + summary_crc (4B).
  // Per MCAP v0 spec, summary_crc covers summary section + Footer opcode (1B)
  // + Footer length (8B) + summary_start (8B) + summary_offset_start (8B).
  if (ok) {
    std::vector<uint8_t> footer_prefix;
    footer_prefix.push_back(kOpFooter);
    AppendU64(&footer_prefix, 20);
    AppendU64(&footer_prefix, summary_start);
    AppendU64(&footer_prefix, 0);
    ok = WriteRaw(footer_prefix.data(), footer_prefix.size(), false, true);
    if (ok) {
      const uint32_t final_summary_crc = McapCrc32Final(summary_crc_);
      std::vector<uint8_t> crc_bytes;
      AppendU32(&crc_bytes, final_summary_crc);
      ok = WriteRaw(crc_bytes.data(), crc_bytes.size(), false, false);
    }
  }

  // Trailing magic.
  if (ok) {
    ok = WriteRaw(kMcapMagic, sizeof(kMcapMagic), false, false);
  }

  if (fp_ != nullptr) {
    if (std::fflush(fp_) != 0 || std::ferror(fp_) != 0) {
      ok = false;
    }
    if (ok && options_.fsync_on_close) {
      if (!SyncFileDescriptor(::fileno(fp_), /*data_only=*/false)) {
        ok = false;
      }
    }
    if (std::fclose(fp_) != 0) {
      ok = false;
    }
    fp_ = nullptr;
    if (ok && options_.fsync_on_close) {
      SyncParentDirectory(file_path_);
    }
  }
  is_open_ = false;
  return ok;
}

bool McapReader::ParseInnerRecords(const uint8_t* data, std::size_t len,
                                   std::string* error) {
  std::size_t pos = 0;
  while (pos < len) {
    if (len - pos < 9) {
      if (error) *error = "truncated inner record header";
      return false;
    }
    const uint8_t op = data[pos++];
    uint64_t rlen = 0;
    if (!ReadU64(data, len, &pos, &rlen) || rlen > len - pos) {
      if (error) *error = "truncated inner record body";
      return false;
    }
    const std::size_t rlen_sz = static_cast<std::size_t>(rlen);
    const uint8_t* body = data + pos;
    std::size_t boff = 0;
    if (op == kOpSchema) {
      McapSchema s;
      if (!ReadU16(body, rlen_sz, &boff, &s.id) ||
          !ReadString(body, rlen_sz, &boff, &s.name) ||
          !ReadString(body, rlen_sz, &boff, &s.encoding) ||
          !ReadString(body, rlen_sz, &boff, &s.data)) {
        if (error) *error = "invalid Schema record";
        return false;
      }
      if (s.id == 0) {
        if (error) *error = "invalid Schema record: id 0 is reserved";
        return false;
      }
      schemas_[s.id] = std::move(s);
    } else if (op == kOpChannel) {
      McapChannel c;
      uint32_t meta_len = 0;
      if (!ReadU16(body, rlen_sz, &boff, &c.id) ||
          !ReadU16(body, rlen_sz, &boff, &c.schema_id) ||
          !ReadString(body, rlen_sz, &boff, &c.topic) ||
          !ReadString(body, rlen_sz, &boff, &c.message_encoding) ||
          !ReadU32(body, rlen_sz, &boff, &meta_len) ||
          static_cast<std::size_t>(meta_len) > rlen_sz - boff) {
        if (error) *error = "invalid Channel record";
        return false;
      }
      const std::size_t meta_end = boff + static_cast<std::size_t>(meta_len);
      while (boff < meta_end) {
        std::string k, v;
        if (!ReadString(body, meta_end, &boff, &k) ||
            !ReadString(body, meta_end, &boff, &v)) {
          if (error) *error = "invalid Channel metadata";
          return false;
        }
        c.metadata[std::move(k)] = std::move(v);
      }
      channels_[c.id] = std::move(c);
    } else if (op == kOpMessage) {
      McapMessage m;
      if (!ReadU16(body, rlen_sz, &boff, &m.channel_id) ||
          !ReadU32(body, rlen_sz, &boff, &m.sequence) ||
          !ReadU64(body, rlen_sz, &boff, &m.log_time) ||
          !ReadU64(body, rlen_sz, &boff, &m.publish_time)) {
        if (error) *error = "invalid Message record";
        return false;
      }
      m.data.assign(reinterpret_cast<const char*>(body + boff), rlen_sz - boff);
      messages_.push_back(std::move(m));
    }
    pos += rlen_sz;
  }
  return true;
}

bool McapReader::OpenAndReadAll(const std::string& file_path,
                                std::string* error) {
  profile_.clear();
  library_.clear();
  schemas_.clear();
  channels_.clear();
  messages_.clear();
  stats_ = McapStatistics{};
  footer_crc_valid_ = false;
  data_crc_valid_ = false;

  std::ifstream in(file_path, std::ios::binary | std::ios::ate);
  if (!in.is_open()) {
    if (error) *error = "failed to open MCAP file";
    return false;
  }
  const std::streamsize file_size = in.tellg();
  if (file_size < 16) {
    if (error) *error = "MCAP file too small";
    return false;
  }
  in.seekg(0, std::ios::beg);
  std::vector<uint8_t> buf(static_cast<std::size_t>(file_size));
  if (!in.read(reinterpret_cast<char*>(buf.data()), file_size)) {
    if (error) *error = "failed to read MCAP file";
    return false;
  }

  if (std::memcmp(buf.data(), kMcapMagic, 8) != 0 ||
      std::memcmp(buf.data() + buf.size() - 8, kMcapMagic, 8) != 0) {
    if (error) *error = "invalid MCAP magic bytes";
    return false;
  }

  std::size_t pos = 8;
  const std::size_t end_pos = buf.size() - 8;
  bool in_summary = false;
  bool has_header = false;
  bool has_data_end = false;
  bool has_footer = false;
  bool is_first_record = true;
  uint64_t summary_start = 0;

  while (pos < end_pos) {
    if (has_footer) {
      if (error) *error = "unexpected trailing record after Footer";
      return false;
    }
    if (end_pos - pos < 9) {
      if (error) *error = "truncated record header";
      return false;
    }
    const std::size_t rec_start = pos;
    const uint8_t op = buf[pos++];
    uint64_t rlen = 0;
    if (!ReadU64(buf.data(), end_pos, &pos, &rlen) || rlen > end_pos - pos) {
      if (error) *error = "truncated record body";
      return false;
    }
    const std::size_t rlen_sz = static_cast<std::size_t>(rlen);
    const uint8_t* body = buf.data() + pos;
    std::size_t boff = 0;

    if (is_first_record) {
      if (op != kOpHeader) {
        if (error) *error = "first MCAP record must be Header";
        return false;
      }
      is_first_record = false;
    }

    if (op == kOpHeader) {
      if (has_header) {
        if (error) *error = "duplicate Header record";
        return false;
      }
      if (!ReadString(body, rlen_sz, &boff, &profile_) ||
          !ReadString(body, rlen_sz, &boff, &library_)) {
        if (error) *error = "invalid Header";
        return false;
      }
      has_header = true;
    } else if (op == kOpSchema || op == kOpChannel || op == kOpMessage) {
      if (!in_summary) {
        if (!ParseInnerRecords(buf.data() + rec_start, 9 + rlen_sz, error)) {
          return false;
        }
      }
    } else if (op == kOpChunk) {
      uint64_t t_start = 0, t_end = 0, uncomp_size = 0, rec_len = 0;
      uint32_t uncomp_crc = 0;
      std::string comp;
      if (!ReadU64(body, rlen_sz, &boff, &t_start) ||
          !ReadU64(body, rlen_sz, &boff, &t_end) ||
          !ReadU64(body, rlen_sz, &boff, &uncomp_size) ||
          !ReadU32(body, rlen_sz, &boff, &uncomp_crc) ||
          !ReadString(body, rlen_sz, &boff, &comp) ||
          !ReadU64(body, rlen_sz, &boff, &rec_len) ||
          rec_len > rlen_sz - boff) {
        if (error) *error = "invalid Chunk record";
        return false;
      }
      if (uncomp_size > kMaxChunkUncompressedSize) {
        if (error) *error = "chunk uncompressed_size exceeds safety limit";
        return false;
      }
      std::vector<uint8_t> raw;
      if (!DecompressBuffer(comp, body + boff, static_cast<std::size_t>(rec_len),
                            uncomp_size, &raw)) {
        if (error) *error = "chunk decompression failed for codec: " + comp;
        return false;
      }
      const uint32_t calc_crc =
          McapCrc32Final(McapCrc32Update(0xFFFFFFFFu, raw.data(), raw.size()));
      if (uncomp_crc != 0 && calc_crc != uncomp_crc) {
        if (error) *error = "chunk uncompressed CRC32 mismatch";
        return false;
      }
      if (!ParseInnerRecords(raw.data(), raw.size(), error)) {
        return false;
      }
    } else if (op == kOpDataEnd) {
      uint32_t expected_crc = 0;
      if (!ReadU32(body, rlen_sz, &boff, &expected_crc)) {
        if (error) *error = "invalid DataEnd";
        return false;
      }
      const uint32_t calc_crc =
          McapCrc32Final(McapCrc32Update(0xFFFFFFFFu, buf.data(), rec_start));
      data_crc_valid_ = (expected_crc == 0 || calc_crc == expected_crc);
      if (!data_crc_valid_) {
        if (error) *error = "DataEnd CRC32 mismatch";
        return false;
      }
      in_summary = true;
      has_data_end = true;
      summary_start = pos + rlen_sz;
    } else if (op == kOpStatistics) {
      uint32_t map_len = 0;
      if (!ReadU64(body, rlen_sz, &boff, &stats_.message_count) ||
          !ReadU16(body, rlen_sz, &boff, &stats_.schema_count) ||
          !ReadU32(body, rlen_sz, &boff, &stats_.channel_count) ||
          !ReadU32(body, rlen_sz, &boff, &stats_.attachment_count) ||
          !ReadU32(body, rlen_sz, &boff, &stats_.metadata_count) ||
          !ReadU32(body, rlen_sz, &boff, &stats_.chunk_count) ||
          !ReadU64(body, rlen_sz, &boff, &stats_.message_start_time) ||
          !ReadU64(body, rlen_sz, &boff, &stats_.message_end_time) ||
          !ReadU32(body, rlen_sz, &boff, &map_len) ||
          static_cast<std::size_t>(map_len) > rlen_sz - boff) {
        if (error) *error = "invalid Statistics";
        return false;
      }
      const std::size_t map_end = boff + static_cast<std::size_t>(map_len);
      while (boff < map_end) {
        uint16_t cid = 0;
        uint64_t cnt = 0;
        if (!ReadU16(body, map_end, &boff, &cid) ||
            !ReadU64(body, map_end, &boff, &cnt)) {
          if (error) *error = "invalid Statistics channel_message_counts";
          return false;
        }
        stats_.channel_message_counts[cid] = cnt;
      }
    } else if (op == kOpFooter) {
      if (rlen_sz != 20) {
        if (error) *error = "invalid Footer length (must be 20 bytes)";
        return false;
      }
      uint64_t f_summary_start = 0, f_summary_off_start = 0;
      uint32_t f_summary_crc = 0;
      if (!ReadU64(body, rlen_sz, &boff, &f_summary_start) ||
          !ReadU64(body, rlen_sz, &boff, &f_summary_off_start) ||
          !ReadU32(body, rlen_sz, &boff, &f_summary_crc)) {
        if (error) *error = "invalid Footer";
        return false;
      }
      if (f_summary_start > rec_start) {
        if (error) *error = "Footer summary_start exceeds Footer offset";
        return false;
      }
      if (f_summary_start > 0) {
        const std::size_t crc_end = rec_start + 9 + 16;
        const uint32_t calc = McapCrc32Final(McapCrc32Update(
            0xFFFFFFFFu, buf.data() + f_summary_start,
            crc_end - static_cast<std::size_t>(f_summary_start)));
        footer_crc_valid_ = (f_summary_crc == 0 || calc == f_summary_crc);
      } else {
        footer_crc_valid_ = (f_summary_crc == 0);
      }
      if (!footer_crc_valid_) {
        if (error) *error = "Footer summary CRC32 mismatch";
        return false;
      }
      has_footer = true;
    }

    pos += rlen_sz;
  }

  (void)summary_start;
  if (!has_header || !has_data_end || !has_footer) {
    if (error) {
      *error = "incomplete MCAP file: missing mandatory Header/DataEnd/Footer";
    }
    return false;
  }
  return true;
}

bool ConvertRecordToMcap(const std::string& record_path,
                         const std::string& mcap_path,
                         const McapWriterOptions& options,
                         std::string* error) {
  RecordReader reader(record_path);
  if (!reader.IsValid()) {
    if (error) *error = "failed to open CyberRT record file: " + record_path;
    return false;
  }

  McapWriter writer;
  if (!writer.Open(mcap_path, options)) {
    if (error) *error = "failed to create MCAP output file: " + mcap_path;
    return false;
  }

  auto fail_and_cleanup = [&](const std::string& msg) {
    if (error) *error = msg;
    writer.Close();
    std::remove(mcap_path.c_str());
    return false;
  };

  std::unordered_map<std::string, uint16_t> schema_ids;
  std::unordered_map<std::string, uint16_t> channel_ids;
  std::unordered_map<uint16_t, uint32_t> channel_seq;

  const auto channels = reader.GetChannelList();
  for (const auto& topic : channels) {
    const std::string msg_type = reader.GetMessageType(topic);
    const std::string raw_desc = reader.GetProtoDesc(topic);
    std::string fds_bytes;
    ProtoDescToFileDescriptorSet(raw_desc, &fds_bytes);

    uint16_t sid = 0;
    if (!msg_type.empty() && !fds_bytes.empty()) {
      const std::string schema_key = msg_type + '\0' + fds_bytes;
      auto sit = schema_ids.find(schema_key);
      if (sit != schema_ids.end()) {
        sid = sit->second;
      } else {
        sid = writer.AddSchema(msg_type, "protobuf", fds_bytes);
        if (sid == 0) {
          return fail_and_cleanup("failed to write schema for " + msg_type);
        }
        schema_ids[schema_key] = sid;
      }
    }
    const uint16_t cid = writer.AddChannel(topic, "protobuf", sid);
    if (cid == 0) {
      return fail_and_cleanup("failed to write channel for " + topic);
    }
    channel_ids[topic] = cid;
  }

  RecordMessage msg;
  while (reader.ReadMessage(&msg)) {
    auto cit = channel_ids.find(msg.channel_name);
    if (cit == channel_ids.end()) {
      const uint16_t cid = writer.AddChannel(msg.channel_name, "protobuf", 0);
      if (cid == 0) {
        return fail_and_cleanup("failed to add dynamic channel " +
                                msg.channel_name);
      }
      cit = channel_ids.emplace(msg.channel_name, cid).first;
    }
    const uint16_t cid = cit->second;
    const uint32_t seq = ++channel_seq[cid];
    if (!writer.WriteMessage(cid, seq, msg.time, msg.time, msg.content.data(),
                             msg.content.size())) {
      return fail_and_cleanup("failed to write MCAP message on " +
                              msg.channel_name);
    }
  }

  if (!writer.Close()) {
    std::remove(mcap_path.c_str());
    if (error) *error = "failed to finalize MCAP file";
    return false;
  }
  return true;
}

}  // namespace record
}  // namespace cyber
}  // namespace apollo
