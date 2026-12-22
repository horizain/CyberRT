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

#ifndef CYBER_RECORD_MCAP_WRITER_H_
#define CYBER_RECORD_MCAP_WRITER_H_

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <map>
#include <string>
#include <type_traits>
#include <unordered_map>
#include <vector>

#include <google/protobuf/descriptor.h>
#include <google/protobuf/message.h>

namespace apollo {
namespace cyber {
namespace record {

enum class McapCompression {
  kNone = 0,
  kZstd = 1,
  kLz4 = 2,
};

struct McapWriterOptions {
  McapCompression compression = McapCompression::kZstd;
  std::size_t chunk_size_bytes = 4 * 1024 * 1024;  // 4 MiB default chunk
  std::string profile = "cyber";
  std::string library = "CyberRT-V11";
  bool fsync_on_close = true;   // Durable fsync(fd) + parent dir sync on Close()
  bool fsync_on_chunk = false;  // Optional fdatasync(fd) after each flushed chunk
};

struct McapSchema {
  uint16_t id = 0;
  std::string name;
  std::string encoding = "protobuf";
  std::string data;
};

struct McapChannel {
  uint16_t id = 0;
  uint16_t schema_id = 0;
  std::string topic;
  std::string message_encoding = "protobuf";
  std::map<std::string, std::string> metadata;
};

struct McapMessage {
  uint16_t channel_id = 0;
  uint32_t sequence = 0;
  uint64_t log_time = 0;
  uint64_t publish_time = 0;
  std::string data;
};

struct McapStatistics {
  uint64_t message_count = 0;
  uint16_t schema_count = 0;
  uint32_t channel_count = 0;
  uint32_t attachment_count = 0;
  uint32_t metadata_count = 0;
  uint32_t chunk_count = 0;
  uint64_t message_start_time = 0;
  uint64_t message_end_time = 0;
  std::map<uint16_t, uint64_t> channel_message_counts;
};

// Standard IEEE 802.3 CRC-32 helper used by MCAP v0 DataEnd, Chunk, and Footer.
uint32_t McapCrc32Update(uint32_t crc, const uint8_t* data, std::size_t len);
uint32_t McapCrc32Final(uint32_t crc);

// Build a self-contained, dependency-ordered google::protobuf::FileDescriptorSet
// (dependencies emitted before dependents, deduplicated by file name) suitable
// for MCAP "protobuf" schema records (Foxglove Studio / mcap CLI compatible).
bool BuildProtobufFileDescriptorSet(
    const google::protobuf::Descriptor* descriptor, std::string* out_fds);
bool BuildProtobufFileDescriptorSetByName(const std::string& full_type_name,
                                          std::string* out_fds);

/**
 * @brief Native spec-compliant MCAP v0 writer (supports none / zstd / lz4
 *        chunk compression, Protobuf schemas, Statistics, DataEnd & Footer CRC).
 */
class McapWriter {
 public:
  McapWriter() = default;
  ~McapWriter();

  McapWriter(const McapWriter&) = delete;
  McapWriter& operator=(const McapWriter&) = delete;

  bool Open(const std::string& file_path,
            const McapWriterOptions& options = McapWriterOptions{});
  bool Close();
  bool IsOpen() const { return is_open_; }

  uint16_t AddSchema(const std::string& name, const std::string& encoding,
                     const std::string& data);
  uint16_t AddChannel(const std::string& topic,
                      const std::string& message_encoding, uint16_t schema_id,
                      const std::map<std::string, std::string>& metadata = {});
  bool WriteMessage(uint16_t channel_id, uint32_t sequence, uint64_t log_time,
                    uint64_t publish_time, const void* data, std::size_t size);

  // Register a Protobuf message schema with its full transitive
  // FileDescriptorSet (deduplicated by full message name within this writer).
  uint16_t AddProtobufSchema(const google::protobuf::Descriptor* descriptor);
  uint16_t AddProtobufSchemaByName(const std::string& full_type_name);
  template <typename MessageT>
  uint16_t AddProtobufSchema() {
    static_assert(std::is_base_of<google::protobuf::Message, MessageT>::value,
                  "MessageT must derive from google::protobuf::Message");
    return AddProtobufSchema(MessageT::descriptor());
  }
  bool WriteProtobufMessage(uint16_t channel_id, uint32_t sequence,
                            uint64_t log_time, uint64_t publish_time,
                            const google::protobuf::Message& msg);

  const McapStatistics& statistics() const { return stats_; }

 private:
  bool WriteRaw(const void* data, std::size_t len, bool update_data_crc,
                bool update_summary_crc = false);
  bool WriteRecord(uint8_t opcode, const std::vector<uint8_t>& body,
                   bool update_data_crc, bool update_summary_crc = false);
  bool FlushChunk();

  FILE* fp_ = nullptr;
  std::string file_path_;
  McapWriterOptions options_;
  bool is_open_ = false;
  uint64_t bytes_written_ = 0;
  uint32_t data_crc_ = 0xFFFFFFFFu;
  uint32_t summary_crc_ = 0xFFFFFFFFu;

  uint16_t next_schema_id_ = 1;
  uint16_t next_channel_id_ = 1;
  std::vector<McapSchema> schemas_;
  std::vector<McapChannel> channels_;
  std::unordered_map<uint16_t, bool> known_channels_;
  std::unordered_map<std::string, uint16_t> protobuf_schema_ids_;

  std::vector<uint8_t> chunk_buf_;
  uint64_t chunk_min_time_ = 0;
  uint64_t chunk_max_time_ = 0;
  bool chunk_has_msg_ = false;

  McapStatistics stats_;
};

/**
 * @brief Lightweight MCAP v0 reader for round-trip verification & inspection.
 */
class McapReader {
 public:
  bool OpenAndReadAll(const std::string& file_path, std::string* error = nullptr);

  const std::string& profile() const { return profile_; }
  const std::string& library() const { return library_; }
  const std::map<uint16_t, McapSchema>& schemas() const { return schemas_; }
  const std::map<uint16_t, McapChannel>& channels() const { return channels_; }
  const std::vector<McapMessage>& messages() const { return messages_; }
  const McapStatistics& statistics() const { return stats_; }
  bool footer_crc_valid() const { return footer_crc_valid_; }
  bool data_crc_valid() const { return data_crc_valid_; }

 private:
  bool ParseInnerRecords(const uint8_t* data, std::size_t len,
                         std::string* error);

  std::string profile_;
  std::string library_;
  std::map<uint16_t, McapSchema> schemas_;
  std::map<uint16_t, McapChannel> channels_;
  std::vector<McapMessage> messages_;
  McapStatistics stats_;
  bool footer_crc_valid_ = false;
  bool data_crc_valid_ = false;
};

/**
 * @brief Convert an existing CyberRT `.record` file into a native `.mcap` v0 file.
 */
bool ConvertRecordToMcap(const std::string& record_path,
                         const std::string& mcap_path,
                         const McapWriterOptions& options = McapWriterOptions{},
                         std::string* error = nullptr);

}  // namespace record
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_RECORD_MCAP_WRITER_H_
