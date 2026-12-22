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

#ifndef CYBER_RECORD_MCAP_READER_H_
#define CYBER_RECORD_MCAP_READER_H_

#include <cstddef>
#include <cstdint>
#include <fstream>
#include <limits>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "cyber/record/mcap_writer.h"

namespace apollo {
namespace cyber {
namespace record {

// Returns true if |file_path| exists and starts with the 8-byte MCAP v0 magic.
bool IsMcapFile(const std::string& file_path);

struct McapReadOptions {
  bool verify_summary_crc = true;
  bool verify_chunk_crc = true;
  bool allow_truncated_recovery = false;  // Recover intact chunks when Footer/magic missing
  uint64_t begin_time_ns = 0;
  uint64_t end_time_ns = std::numeric_limits<uint64_t>::max();
  std::set<std::string> include_topics;  // empty = include all topics
  std::set<std::string> exclude_topics;
};

/**
 * @brief Streaming, spec-compliant MCAP v0 reader.
 *
 * - Open() validates leading/trailing magic, Header, Footer, and Summary
 *   (Schemas, Channels, Statistics) in O(1) without reading the Data section,
 *   making `cyber_recorder info` instant even on multi-gigabyte bags.
 * - ReadNextMessage() streams chunk-by-chunk (holding at most one decompressed
 *   chunk in memory), supports zstd/lz4/none, skips out-of-range chunks without
 *   decompression, and ignores unknown optional MCAP opcodes cleanly.
 */
class McapStreamReader {
 public:
  McapStreamReader() = default;
  ~McapStreamReader();

  McapStreamReader(const McapStreamReader&) = delete;
  McapStreamReader& operator=(const McapStreamReader&) = delete;

  bool Open(const std::string& file_path,
            const McapReadOptions& options = McapReadOptions{},
            std::string* error = nullptr);
  void Close();
  bool IsOpen() const { return is_open_; }

  // Reads the next message matching options (time window + topic filters).
  // Returns true if a message was produced.
  // Returns false on normal EOF (*error untouched/empty) or on parse error
  // (*error populated).
  bool ReadNextMessage(McapMessage* out, std::string* topic_out = nullptr,
                       std::string* error = nullptr);

  // Rewinds the data cursor back to the first record after the Header.
  bool Reset(std::string* error = nullptr);

  const std::string& profile() const { return profile_; }
  const std::string& library() const { return library_; }
  uint64_t file_size() const { return file_size_; }
  const std::map<uint16_t, McapSchema>& schemas() const { return schemas_; }
  const std::map<uint16_t, McapChannel>& channels() const { return channels_; }
  const McapStatistics& statistics() const { return stats_; }
  bool footer_crc_valid() const { return footer_crc_valid_; }
  bool is_truncated_recovered() const { return is_truncated_recovered_; }

 private:
  bool ParseSummary(uint64_t summary_start, uint64_t footer_offset,
                    uint32_t expected_summary_crc, std::string* error);
  bool RecoverTruncatedDataSection(std::string* error);
  bool ReadRecordHeaderAtCursor(uint8_t* opcode, uint64_t* rlen,
                                std::string* error);
  bool ReadExact(void* dst, std::size_t len, std::string* error);
  bool TopicAllowed(const std::string& topic) const;
  bool PopMessageFromChunk(McapMessage* out, std::string* topic_out,
                           std::string* error);

  std::ifstream in_;
  McapReadOptions options_;
  bool is_open_ = false;
  uint64_t file_size_ = 0;
  uint64_t data_start_offset_ = 0;
  uint64_t data_end_limit_ = 0;
  uint64_t cursor_ = 0;
  bool eof_reached_ = false;

  std::string profile_;
  std::string library_;
  std::map<uint16_t, McapSchema> schemas_;
  std::map<uint16_t, McapChannel> channels_;
  McapStatistics stats_;
  bool footer_crc_valid_ = false;
  bool has_summary_channels_ = false;
  bool is_truncated_recovered_ = false;

  // At most one decompressed chunk resident in memory at a time.
  std::vector<uint8_t> chunk_buf_;
  std::size_t chunk_pos_ = 0;
};

}  // namespace record
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_RECORD_MCAP_READER_H_
