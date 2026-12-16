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

#include "cyber/record/mcap_reader.h"

#include <lz4frame.h>
#include <zstd.h>

#include <algorithm>
#include <cstring>
#include <limits>
#include <utility>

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

// Hard upper bounds to prevent OOM DoS from crafted/corrupted MCAP headers.
constexpr uint64_t kMaxChunkUncompressedSize = 256ULL * 1024 * 1024;
constexpr uint64_t kMaxSummarySize = 64ULL * 1024 * 1024;
constexpr uint64_t kMaxSingleRecordSize = 256ULL * 1024 * 1024;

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

bool ParseSchemaBody(const uint8_t* body, std::size_t len, McapSchema* out) {
  std::size_t off = 0;
  if (!ReadU16(body, len, &off, &out->id) || out->id == 0 ||
      !ReadString(body, len, &off, &out->name) ||
      !ReadString(body, len, &off, &out->encoding) ||
      !ReadString(body, len, &off, &out->data)) {
    return false;
  }
  return true;
}

bool ParseChannelBody(const uint8_t* body, std::size_t len, McapChannel* out) {
  std::size_t off = 0;
  uint32_t meta_len = 0;
  if (!ReadU16(body, len, &off, &out->id) ||
      !ReadU16(body, len, &off, &out->schema_id) ||
      !ReadString(body, len, &off, &out->topic) ||
      !ReadString(body, len, &off, &out->message_encoding) ||
      !ReadU32(body, len, &off, &meta_len)) {
    return false;
  }
  if (static_cast<std::size_t>(meta_len) > len - off) return false;
  const std::size_t meta_end = off + meta_len;
  out->metadata.clear();
  while (off < meta_end) {
    std::string k, v;
    if (!ReadString(body, meta_end, &off, &k) ||
        !ReadString(body, meta_end, &off, &v)) {
      return false;
    }
    out->metadata[std::move(k)] = std::move(v);
  }
  return true;
}

bool ParseStatisticsBody(const uint8_t* body, std::size_t len,
                         McapStatistics* out) {
  std::size_t off = 0;
  uint32_t map_len = 0;
  if (!ReadU64(body, len, &off, &out->message_count) ||
      !ReadU16(body, len, &off, &out->schema_count) ||
      !ReadU32(body, len, &off, &out->channel_count) ||
      !ReadU32(body, len, &off, &out->attachment_count) ||
      !ReadU32(body, len, &off, &out->metadata_count) ||
      !ReadU32(body, len, &off, &out->chunk_count) ||
      !ReadU64(body, len, &off, &out->message_start_time) ||
      !ReadU64(body, len, &off, &out->message_end_time) ||
      !ReadU32(body, len, &off, &map_len)) {
    return false;
  }
  if (static_cast<std::size_t>(map_len) > len - off) return false;
  const std::size_t map_end = off + map_len;
  out->channel_message_counts.clear();
  while (off < map_end) {
    uint16_t cid = 0;
    uint64_t cnt = 0;
    if (!ReadU16(body, map_end, &off, &cid) ||
        !ReadU64(body, map_end, &off, &cnt)) {
      return false;
    }
    out->channel_message_counts[cid] = cnt;
  }
  return true;
}

bool DecompressChunkData(const std::string& compression, const uint8_t* src,
                         std::size_t src_len, uint64_t uncompressed_size,
                         std::vector<uint8_t>* out, std::string* error) {
  if (uncompressed_size > kMaxChunkUncompressedSize) {
    if (error) {
      *error = "MCAP chunk uncompressed_size exceeds 256 MiB safety limit";
    }
    return false;
  }
  if (compression.empty()) {
    if (src_len != uncompressed_size) {
      if (error) *error = "Uncompressed MCAP chunk size mismatch";
      return false;
    }
    out->assign(src, src + src_len);
    return true;
  }
  if (compression == "zstd") {
    out->resize(static_cast<std::size_t>(uncompressed_size));
    const std::size_t rc = ZSTD_decompress(out->data(), out->size(), src, src_len);
    if (ZSTD_isError(rc) || rc != uncompressed_size) {
      if (error) {
        *error = std::string("ZSTD chunk decompression failed: ") +
                 (ZSTD_isError(rc) ? ZSTD_getErrorName(rc) : "size mismatch");
      }
      return false;
    }
    return true;
  }
  if (compression == "lz4") {
    LZ4F_dctx* dctx = nullptr;
    if (LZ4F_isError(LZ4F_createDecompressionContext(&dctx, LZ4F_VERSION)) ||
        dctx == nullptr) {
      if (error) *error = "Failed to create LZ4F decompression context";
      return false;
    }
    out->resize(static_cast<std::size_t>(uncompressed_size));
    std::size_t src_off = 0;
    std::size_t dst_off = 0;
    std::size_t hint = 1;
    while (src_off < src_len) {
      std::size_t dst_rem = out->size() - dst_off;
      std::size_t src_rem = src_len - src_off;
      hint = LZ4F_decompress(dctx, out->data() + dst_off, &dst_rem,
                             src + src_off, &src_rem, nullptr);
      if (LZ4F_isError(hint)) {
        LZ4F_freeDecompressionContext(dctx);
        if (error) {
          *error = std::string("LZ4F chunk decompression failed: ") +
                   LZ4F_getErrorName(hint);
        }
        return false;
      }
      dst_off += dst_rem;
      src_off += src_rem;
      if (src_rem == 0 && dst_rem == 0) break;
    }
    LZ4F_freeDecompressionContext(dctx);
    if (hint != 0 || src_off != src_len || dst_off != uncompressed_size) {
      if (error) *error = "LZ4F chunk decompression incomplete or size mismatch";
      return false;
    }
    return true;
  }
  if (error) *error = "Unsupported MCAP chunk compression: " + compression;
  return false;
}

}  // namespace

bool IsMcapFile(const std::string& file_path) {
  std::ifstream in(file_path, std::ios::binary);
  if (!in.is_open()) return false;
  uint8_t magic[8] = {};
  in.read(reinterpret_cast<char*>(magic), sizeof(magic));
  if (in.gcount() != sizeof(magic)) return false;
  return std::memcmp(magic, kMcapMagic, sizeof(magic)) == 0;
}

McapStreamReader::~McapStreamReader() { Close(); }

void McapStreamReader::Close() {
  if (in_.is_open()) {
    in_.close();
  }
  is_open_ = false;
  file_size_ = 0;
  data_start_offset_ = 0;
  data_end_limit_ = 0;
  cursor_ = 0;
  eof_reached_ = false;
  chunk_buf_.clear();
  chunk_pos_ = 0;
}

bool McapStreamReader::ReadExact(void* dst, std::size_t len,
                                 std::string* error) {
  if (len == 0) return true;
  in_.read(reinterpret_cast<char*>(dst), static_cast<std::streamsize>(len));
  if (static_cast<std::size_t>(in_.gcount()) != len) {
    if (error) *error = "Unexpected EOF while reading MCAP file";
    return false;
  }
  cursor_ += len;
  return true;
}

bool McapStreamReader::ReadRecordHeaderAtCursor(uint8_t* opcode, uint64_t* rlen,
                                                std::string* error) {
  uint8_t hdr[9] = {};
  if (!ReadExact(hdr, sizeof(hdr), error)) return false;
  *opcode = hdr[0];
  std::size_t off = 1;
  return ReadU64(hdr, sizeof(hdr), &off, rlen);
}

bool McapStreamReader::TopicAllowed(const std::string& topic) const {
  if (!options_.exclude_topics.empty() &&
      options_.exclude_topics.count(topic) > 0) {
    return false;
  }
  if (!options_.include_topics.empty() &&
      options_.include_topics.count(topic) == 0) {
    return false;
  }
  return true;
}

bool McapStreamReader::Open(const std::string& file_path,
                            const McapReadOptions& options,
                            std::string* error) {
  if (error) error->clear();
  Close();
  options_ = options;
  profile_.clear();
  library_.clear();
  schemas_.clear();
  channels_.clear();
  stats_ = McapStatistics{};
  footer_crc_valid_ = false;
  has_summary_channels_ = false;

  in_.open(file_path, std::ios::binary | std::ios::ate);
  if (!in_.is_open()) {
    if (error) *error = "Failed to open MCAP file: " + file_path;
    return false;
  }
  const std::streampos end_pos = in_.tellg();
  if (end_pos < 45) {
    if (error) *error = "MCAP file too small (< 45 bytes)";
    Close();
    return false;
  }
  file_size_ = static_cast<uint64_t>(end_pos);

  // 1. Validate leading & trailing magic.
  uint8_t lead_magic[8] = {};
  uint8_t trail_magic[8] = {};
  in_.seekg(0, std::ios::beg);
  cursor_ = 0;
  if (!ReadExact(lead_magic, 8, error) ||
      std::memcmp(lead_magic, kMcapMagic, 8) != 0) {
    if (error && error->empty()) *error = "Invalid leading MCAP magic";
    Close();
    return false;
  }
  in_.seekg(static_cast<std::streamoff>(file_size_ - 8), std::ios::beg);
  cursor_ = file_size_ - 8;
  if (!ReadExact(trail_magic, 8, error) ||
      std::memcmp(trail_magic, kMcapMagic, 8) != 0) {
    if (error && error->empty()) *error = "Invalid trailing MCAP magic";
    Close();
    return false;
  }

  // 2. Parse Header record at offset 8.
  in_.seekg(8, std::ios::beg);
  cursor_ = 8;
  uint8_t hdr_op = 0;
  uint64_t hdr_len = 0;
  if (!ReadRecordHeaderAtCursor(&hdr_op, &hdr_len, error) ||
      hdr_op != kOpHeader || hdr_len > kMaxSingleRecordSize ||
      cursor_ + hdr_len > file_size_ - 8 - 29) {
    if (error && error->empty()) *error = "Invalid or truncated MCAP Header";
    Close();
    return false;
  }
  std::vector<uint8_t> hdr_body(static_cast<std::size_t>(hdr_len));
  if (!ReadExact(hdr_body.data(), hdr_body.size(), error)) {
    Close();
    return false;
  }
  std::size_t hoff = 0;
  if (!ReadString(hdr_body.data(), hdr_body.size(), &hoff, &profile_) ||
      !ReadString(hdr_body.data(), hdr_body.size(), &hoff, &library_)) {
    if (error) *error = "Malformed MCAP Header fields";
    Close();
    return false;
  }
  data_start_offset_ = cursor_;

  // 3. Parse Footer record at file_size - 8 - 29.
  const uint64_t footer_offset = file_size_ - 8 - 29;
  if (footer_offset < data_start_offset_) {
    if (error) *error = "Corrupt MCAP layout: Footer overlaps Header";
    Close();
    return false;
  }
  in_.seekg(static_cast<std::streamoff>(footer_offset), std::ios::beg);
  cursor_ = footer_offset;
  uint8_t ftr_op = 0;
  uint64_t ftr_len = 0;
  if (!ReadRecordHeaderAtCursor(&ftr_op, &ftr_len, error) ||
      ftr_op != kOpFooter || ftr_len != 20) {
    if (error && error->empty()) *error = "Invalid MCAP Footer record";
    Close();
    return false;
  }
  uint8_t ftr_body[20] = {};
  if (!ReadExact(ftr_body, sizeof(ftr_body), error)) {
    Close();
    return false;
  }
  std::size_t foff = 0;
  uint64_t summary_start = 0;
  uint64_t summary_offset_start = 0;
  uint32_t summary_crc = 0;
  if (!ReadU64(ftr_body, sizeof(ftr_body), &foff, &summary_start) ||
      !ReadU64(ftr_body, sizeof(ftr_body), &foff, &summary_offset_start) ||
      !ReadU32(ftr_body, sizeof(ftr_body), &foff, &summary_crc)) {
    if (error) *error = "Malformed MCAP Footer body";
    Close();
    return false;
  }
  (void)summary_offset_start;

  if (summary_start != 0 &&
      (summary_start < data_start_offset_ || summary_start > footer_offset)) {
    if (error) *error = "Invalid MCAP Footer summary_start offset";
    Close();
    return false;
  }
  data_end_limit_ = (summary_start != 0) ? summary_start : footer_offset;

  // 4. Parse Summary section (O(1) relative to data size).
  if (summary_start != 0) {
    if (!ParseSummary(summary_start, footer_offset, summary_crc, error)) {
      Close();
      return false;
    }
  } else {
    footer_crc_valid_ = (summary_crc == 0);
    if (options_.verify_summary_crc && summary_crc != 0) {
      if (error) *error = "MCAP Footer has non-zero summary_crc with summary_start == 0";
      Close();
      return false;
    }
  }
  has_summary_channels_ = !channels_.empty();

  // 5. Rewind cursor to data_start_offset_ for streaming reads.
  is_open_ = true;
  if (!Reset(error)) {
    Close();
    return false;
  }
  return true;
}

bool McapStreamReader::ParseSummary(uint64_t summary_start,
                                    uint64_t footer_offset,
                                    uint32_t expected_summary_crc,
                                    std::string* error) {
  const uint64_t summary_len = footer_offset - summary_start;
  if (summary_len > kMaxSummarySize) {
    if (error) *error = "MCAP Summary section exceeds 64 MiB safety limit";
    return false;
  }
  // Read [summary_start .. footer_offset + 25) so we can verify summary_crc
  // directly (MCAP v0 spec: summary_crc covers summary section + footer opcode
  // + footer len + summary_start + summary_offset_start = 25 bytes).
  const std::size_t total_len = static_cast<std::size_t>(summary_len + 25);
  std::vector<uint8_t> buf(total_len);
  in_.seekg(static_cast<std::streamoff>(summary_start), std::ios::beg);
  cursor_ = summary_start;
  if (!ReadExact(buf.data(), buf.size(), error)) return false;

  if (expected_summary_crc != 0) {
    uint32_t crc = 0xFFFFFFFFu;
    crc = McapCrc32Update(crc, buf.data(), buf.size());
    crc = McapCrc32Final(crc);
    footer_crc_valid_ = (crc == expected_summary_crc);
    if (options_.verify_summary_crc && !footer_crc_valid_) {
      if (error) *error = "MCAP Footer summary_crc mismatch";
      return false;
    }
  } else {
    footer_crc_valid_ = true;
  }

  std::size_t off = 0;
  const std::size_t slen = static_cast<std::size_t>(summary_len);
  while (off < slen) {
    if (slen - off < 9) {
      if (error) *error = "Truncated record header in MCAP Summary";
      return false;
    }
    const uint8_t op = buf[off++];
    uint64_t rlen = 0;
    if (!ReadU64(buf.data(), slen, &off, &rlen) || rlen > slen - off) {
      if (error) *error = "Truncated record body in MCAP Summary";
      return false;
    }
    const uint8_t* body = buf.data() + off;
    const std::size_t blen = static_cast<std::size_t>(rlen);
    off += blen;

    if (op == kOpSchema) {
      McapSchema s;
      if (!ParseSchemaBody(body, blen, &s)) {
        if (error) *error = "Malformed Schema record in Summary";
        return false;
      }
      schemas_[s.id] = std::move(s);
    } else if (op == kOpChannel) {
      McapChannel c;
      if (!ParseChannelBody(body, blen, &c)) {
        if (error) *error = "Malformed Channel record in Summary";
        return false;
      }
      channels_[c.id] = std::move(c);
    } else if (op == kOpStatistics) {
      if (!ParseStatisticsBody(body, blen, &stats_)) {
        if (error) *error = "Malformed Statistics record in Summary";
        return false;
      }
    }
    // Other summary opcodes (ChunkIndex 0x08, SummaryOffset 0x0E, etc.) are
    // skipped cleanly.
  }
  return true;
}

bool McapStreamReader::Reset(std::string* error) {
  if (!is_open_) {
    if (error) *error = "McapStreamReader is not open";
    return false;
  }
  in_.clear();
  in_.seekg(static_cast<std::streamoff>(data_start_offset_), std::ios::beg);
  if (!in_.good()) {
    if (error) *error = "Failed to seek to MCAP data section";
    return false;
  }
  cursor_ = data_start_offset_;
  eof_reached_ = false;
  chunk_buf_.clear();
  chunk_pos_ = 0;
  return true;
}

bool McapStreamReader::PopMessageFromChunk(McapMessage* out,
                                           std::string* topic_out,
                                           std::string* error) {
  while (chunk_pos_ < chunk_buf_.size()) {
    if (chunk_buf_.size() - chunk_pos_ < 9) {
      if (error) *error = "Truncated inner record header in MCAP chunk";
      return false;
    }
    const uint8_t op = chunk_buf_[chunk_pos_++];
    uint64_t rlen = 0;
    if (!ReadU64(chunk_buf_.data(), chunk_buf_.size(), &chunk_pos_, &rlen) ||
        rlen > chunk_buf_.size() - chunk_pos_) {
      if (error) *error = "Truncated inner record body in MCAP chunk";
      return false;
    }
    const uint8_t* body = chunk_buf_.data() + chunk_pos_;
    const std::size_t blen = static_cast<std::size_t>(rlen);
    chunk_pos_ += blen;

    if (op == kOpSchema) {
      McapSchema s;
      if (!ParseSchemaBody(body, blen, &s)) {
        if (error) *error = "Malformed Schema record in chunk";
        return false;
      }
      schemas_[s.id] = std::move(s);
    } else if (op == kOpChannel) {
      McapChannel c;
      if (!ParseChannelBody(body, blen, &c)) {
        if (error) *error = "Malformed Channel record in chunk";
        return false;
      }
      channels_[c.id] = std::move(c);
    } else if (op == kOpMessage) {
      if (blen < 22) {
        if (error) *error = "Truncated Message record in chunk";
        return false;
      }
      std::size_t moff = 0;
      McapMessage m;
      if (!ReadU16(body, blen, &moff, &m.channel_id) ||
          !ReadU32(body, blen, &moff, &m.sequence) ||
          !ReadU64(body, blen, &moff, &m.log_time) ||
          !ReadU64(body, blen, &moff, &m.publish_time)) {
        if (error) *error = "Malformed Message header in chunk";
        return false;
      }
      if (m.log_time < options_.begin_time_ns ||
          m.log_time > options_.end_time_ns) {
        continue;
      }
      auto cit = channels_.find(m.channel_id);
      const std::string topic = (cit != channels_.end()) ? cit->second.topic : "";
      if (!TopicAllowed(topic)) {
        continue;
      }
      m.data.assign(reinterpret_cast<const char*>(body + moff), blen - moff);
      *out = std::move(m);
      if (topic_out) *topic_out = topic;
      return true;
    }
  }
  chunk_buf_.clear();
  chunk_pos_ = 0;
  return false;
}

bool McapStreamReader::ReadNextMessage(McapMessage* out, std::string* topic_out,
                                       std::string* error) {
  if (error) error->clear();
  if (!is_open_ || out == nullptr) {
    if (error) *error = "McapStreamReader not open or null output";
    return false;
  }
  if (eof_reached_) return false;

  while (true) {
    if (chunk_pos_ < chunk_buf_.size()) {
      std::string inner_err;
      if (PopMessageFromChunk(out, topic_out, &inner_err)) {
        return true;
      }
      if (!inner_err.empty()) {
        if (error) *error = std::move(inner_err);
        return false;
      }
    }

    if (cursor_ >= data_end_limit_) {
      eof_reached_ = true;
      return false;
    }
    if (data_end_limit_ - cursor_ < 9) {
      if (error) *error = "Truncated record header at end of MCAP data section";
      return false;
    }

    uint8_t op = 0;
    uint64_t rlen = 0;
    if (!ReadRecordHeaderAtCursor(&op, &rlen, error)) {
      return false;
    }
    if (rlen > data_end_limit_ - cursor_) {
      if (error) *error = "MCAP record length exceeds data section bounds";
      return false;
    }

    if (op == kOpDataEnd) {
      if (rlen != 4) {
        if (error) *error = "Malformed MCAP DataEnd record length";
        return false;
      }
      in_.seekg(static_cast<std::streamoff>(rlen), std::ios::cur);
      if (!in_.good()) {
        if (error) *error = "Failed to seek past MCAP DataEnd record";
        return false;
      }
      cursor_ += rlen;
      eof_reached_ = true;
      return false;
    }

    if (op == kOpChunk) {
      if (rlen > kMaxSingleRecordSize) {
        if (error) *error = "MCAP Chunk record exceeds safety limit";
        return false;
      }
      // Read fixed 28 bytes (start_time, end_time, uncomp_size, uncomp_crc) +
      // compression string + records_len so we can fast-skip out-of-range
      // chunks without reading or decompressing their payload.
      if (rlen < 40) {
        if (error) *error = "Truncated MCAP Chunk header";
        return false;
      }
      const uint64_t chunk_body_end = cursor_ + rlen;
      uint8_t fixed[32] = {};
      if (!ReadExact(fixed, 32, error)) return false;
      std::size_t coff = 0;
      uint64_t t_start = 0, t_end = 0, uncomp_size = 0;
      uint32_t uncomp_crc = 0, comp_len = 0;
      ReadU64(fixed, 32, &coff, &t_start);
      ReadU64(fixed, 32, &coff, &t_end);
      ReadU64(fixed, 32, &coff, &uncomp_size);
      ReadU32(fixed, 32, &coff, &uncomp_crc);
      ReadU32(fixed, 32, &coff, &comp_len);

      if (comp_len > 64 || cursor_ + comp_len + 8 > chunk_body_end) {
        if (error) *error = "Invalid MCAP Chunk compression field";
        return false;
      }
      std::string compression(comp_len, '\0');
      if (comp_len > 0 && !ReadExact(&compression[0], comp_len, error)) {
        return false;
      }
      uint8_t rlen_buf[8] = {};
      if (!ReadExact(rlen_buf, 8, error)) return false;
      std::size_t roff = 0;
      uint64_t records_len = 0;
      ReadU64(rlen_buf, 8, &roff, &records_len);
      if (cursor_ + records_len != chunk_body_end) {
        if (error) *error = "MCAP Chunk records_len mismatch";
        return false;
      }

      // Fast time-range skip: only safe when Summary already populated channels_
      // (otherwise early chunks may hold Schema/Channel definitions).
      if (has_summary_channels_ && t_start != 0 && t_end >= t_start &&
          (options_.end_time_ns < t_start || options_.begin_time_ns > t_end)) {
        in_.seekg(static_cast<std::streamoff>(records_len), std::ios::cur);
        if (!in_.good()) {
          if (error) *error = "Failed to seek past skipped MCAP Chunk";
          return false;
        }
        cursor_ += records_len;
        continue;
      }

      std::vector<uint8_t> comp_data(static_cast<std::size_t>(records_len));
      if (!ReadExact(comp_data.data(), comp_data.size(), error)) return false;

      std::vector<uint8_t> decompressed;
      if (!DecompressChunkData(compression, comp_data.data(), comp_data.size(),
                               uncomp_size, &decompressed, error)) {
        chunk_buf_.clear();
        chunk_pos_ = 0;
        return false;
      }
      if (options_.verify_chunk_crc && uncomp_crc != 0) {
        uint32_t crc = 0xFFFFFFFFu;
        crc = McapCrc32Update(crc, decompressed.data(), decompressed.size());
        crc = McapCrc32Final(crc);
        if (crc != uncomp_crc) {
          chunk_buf_.clear();
          chunk_pos_ = 0;
          if (error) *error = "MCAP Chunk uncompressed_crc mismatch";
          return false;
        }
      }
      chunk_buf_.swap(decompressed);
      chunk_pos_ = 0;
      continue;
    }

    if (op == kOpSchema || op == kOpChannel || op == kOpMessage) {
      if (rlen > kMaxSingleRecordSize) {
        if (error) *error = "MCAP unchunked record exceeds safety limit";
        return false;
      }
      std::vector<uint8_t> body(static_cast<std::size_t>(rlen));
      if (!ReadExact(body.data(), body.size(), error)) return false;

      if (op == kOpSchema) {
        McapSchema s;
        if (!ParseSchemaBody(body.data(), body.size(), &s)) {
          if (error) *error = "Malformed unchunked Schema record";
          return false;
        }
        schemas_[s.id] = std::move(s);
      } else if (op == kOpChannel) {
        McapChannel c;
        if (!ParseChannelBody(body.data(), body.size(), &c)) {
          if (error) *error = "Malformed unchunked Channel record";
          return false;
        }
        channels_[c.id] = std::move(c);
      } else if (op == kOpMessage) {
        if (body.size() < 22) {
          if (error) *error = "Truncated unchunked Message record";
          return false;
        }
        std::size_t moff = 0;
        McapMessage m;
        ReadU16(body.data(), body.size(), &moff, &m.channel_id);
        ReadU32(body.data(), body.size(), &moff, &m.sequence);
        ReadU64(body.data(), body.size(), &moff, &m.log_time);
        ReadU64(body.data(), body.size(), &moff, &m.publish_time);
        if (m.log_time < options_.begin_time_ns ||
            m.log_time > options_.end_time_ns) {
          continue;
        }
        auto cit = channels_.find(m.channel_id);
        const std::string topic =
            (cit != channels_.end()) ? cit->second.topic : "";
        if (!TopicAllowed(topic)) continue;
        m.data.assign(reinterpret_cast<const char*>(body.data() + moff),
                      body.size() - moff);
        *out = std::move(m);
        if (topic_out) *topic_out = topic;
        return true;
      }
      continue;
    }

    // Skip any other optional/unknown MCAP opcode (Attachment 0x09, Metadata
    // 0x0C, MessageIndex 0x07, etc.) cleanly for full spec compliance.
    in_.seekg(static_cast<std::streamoff>(rlen), std::ios::cur);
    if (!in_.good()) {
      if (error) *error = "Failed to seek past optional MCAP record";
      return false;
    }
    cursor_ += rlen;
  }
}

}  // namespace record
}  // namespace cyber
}  // namespace apollo
