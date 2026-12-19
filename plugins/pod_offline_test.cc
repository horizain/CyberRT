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

#include <gtest/gtest.h>
#include <unistd.h>

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

#include "cyber/message/pod_schema.h"
#include "cyber/message/pod_traits.h"
#include "cyber/record/mcap_writer.h"
#include "cyber/record/pod_inspector.h"
#include "cyber/record/pod_mcap.h"
#include "cyber/record/record_writer.h"

namespace pod_offline_test {

struct PodA {
  uint64_t timestamp_ns;
  uint32_t seq;
  uint32_t flags;
  float ax;
  float ay;
};

struct PodB {
  uint64_t timestamp_ns;
  uint32_t seq;
  uint32_t flags;
  float ay;
  float ax;
};

}  // namespace pod_offline_test

CYBER_DEFINE_POD_MESSAGE(pod_offline_test::PodA, 1)
CYBER_DEFINE_POD_MESSAGE(pod_offline_test::PodB, 1)

namespace apollo {
namespace cyber {
namespace record {
namespace {

using message::BuildPodSchemaDesc;
using message::FormatPodHexU64;
using message::kPodOpaqueLayoutHash;
using message::kPodWireMagic;
using message::NativePodEndianFlag;
using message::PodSchemaDesc;
using message::PodWireHeader;
using message::SerializePodSchemaJson;
using pod_offline_test::PodA;
using pod_offline_test::PodB;

class ScopedEnv {
 public:
  ScopedEnv(const char* name, const std::string& value) : name_(name) {
    const char* old = std::getenv(name_.c_str());
    if (old != nullptr) {
      had_old_ = true;
      old_value_ = old;
    }
    ::setenv(name_.c_str(), value.c_str(), 1);
  }
  ~ScopedEnv() {
    if (had_old_) {
      ::setenv(name_.c_str(), old_value_.c_str(), 1);
    } else {
      ::unsetenv(name_.c_str());
    }
  }

 private:
  std::string name_;
  bool had_old_ = false;
  std::string old_value_;
};

class ScopedPath {
 public:
  explicit ScopedPath(std::string path) : path_(std::move(path)) {}
  ~ScopedPath() {
    std::error_code ec;
    std::filesystem::remove_all(path_, ec);
  }
  const std::string& path() const { return path_; }

 private:
  std::string path_;
};

std::string UniqueName(const std::string& tag) {
  return "pod_offline_" + tag + "_" + std::to_string(getpid());
}

bool WriteTextFile(const std::string& path, const std::string& content) {
  std::ofstream out(path, std::ios::binary | std::ios::trunc);
  if (!out.is_open()) return false;
  out.write(content.data(), static_cast<std::streamsize>(content.size()));
  return out.good();
}

struct SchemaDef {
  std::string name;
  std::string encoding;
  std::string data;
};

struct ChannelDef {
  std::string topic;
  std::string message_encoding;
  int schema_index = -1;
  std::map<std::string, std::string> metadata;
};

struct MessageDef {
  int channel_index = 0;
  uint32_t sequence = 0;
  uint64_t log_time = 0;
  uint64_t publish_time = 0;
  std::string data;
};

bool BuildMcap(const std::string& path, McapCompression compression,
               const std::vector<SchemaDef>& schemas,
               const std::vector<ChannelDef>& channels,
               const std::vector<MessageDef>& messages) {
  McapWriterOptions opts;
  opts.compression = compression;
  McapWriter writer;
  if (!writer.Open(path, opts)) return false;
  std::vector<uint16_t> schema_ids;
  for (const auto& s : schemas) {
    const uint16_t id = writer.AddSchema(s.name, s.encoding, s.data);
    if (id == 0) return false;
    schema_ids.push_back(id);
  }
  std::vector<uint16_t> channel_ids;
  for (const auto& c : channels) {
    const uint16_t sid =
        (c.schema_index >= 0 &&
         static_cast<size_t>(c.schema_index) < schema_ids.size())
            ? schema_ids[static_cast<size_t>(c.schema_index)]
            : 0;
    const uint16_t id =
        writer.AddChannel(c.topic, c.message_encoding, sid, c.metadata);
    if (id == 0) return false;
    channel_ids.push_back(id);
  }
  for (const auto& m : messages) {
    if (m.channel_index < 0 ||
        static_cast<size_t>(m.channel_index) >= channel_ids.size()) {
      return false;
    }
    if (!writer.WriteMessage(channel_ids[static_cast<size_t>(m.channel_index)],
                             m.sequence, m.log_time, m.publish_time,
                             m.data.data(), m.data.size())) {
      return false;
    }
  }
  return writer.Close();
}

std::string MakeWire(const PodSchemaDesc& schema, const void* payload,
                     size_t payload_size, bool override_reserved = false,
                     uint64_t reserved = 0) {
  PodWireHeader hdr{};
  hdr.magic = kPodWireMagic;
  hdr.version = schema.version;
  hdr.type_hash = schema.type_hash;
  hdr.payload_size = static_cast<uint32_t>(payload_size);
  hdr.payload_offset = static_cast<uint16_t>(sizeof(PodWireHeader));
  hdr.flags = NativePodEndianFlag();
  hdr.reserved = override_reserved ? reserved : schema.layout_hash;
  std::string wire(sizeof(PodWireHeader) + payload_size, '\0');
  std::memcpy(wire.data(), &hdr, sizeof(hdr));
  if (payload_size > 0) {
    std::memcpy(wire.data() + sizeof(hdr), payload, payload_size);
  }
  return wire;
}

std::string MakeWireA(const PodSchemaDesc& schema, const PodA& msg,
                      bool override_reserved = false, uint64_t reserved = 0) {
  return MakeWire(schema, &msg, sizeof(msg), override_reserved, reserved);
}

std::string MakeWireB(const PodSchemaDesc& schema, const PodB& msg,
                      bool override_reserved = false, uint64_t reserved = 0) {
  return MakeWire(schema, &msg, sizeof(msg), override_reserved, reserved);
}

struct SchemaPair {
  PodSchemaDesc a;
  PodSchemaDesc b;
  std::string json_a;
  std::string json_b;
};

SchemaPair MakeSchemas() {
  SchemaPair p;
  p.a = BuildPodSchemaDesc<PodA>();
  p.b = BuildPodSchemaDesc<PodB>();
  p.b.type_hash = p.a.type_hash;
  p.b.name = p.a.name;
  std::string json;
  EXPECT_TRUE(SerializePodSchemaJson(p.a, &p.json_a));
  EXPECT_TRUE(SerializePodSchemaJson(p.b, &p.json_b));
  return p;
}

struct RunResult {
  PodDecodeResult result;
  std::string out;
  std::string err;
};

RunResult RunDecode(PodDecodeOptions opts) {
  std::ostringstream out;
  std::ostringstream err;
  opts.out = &out;
  opts.err = &err;
  RunResult rr;
  rr.result = InspectPodFile(opts);
  rr.out = out.str();
  rr.err = err.str();
  return rr;
}

std::vector<std::string> SplitLines(const std::string& text) {
  std::vector<std::string> lines;
  size_t start = 0;
  while (start < text.size()) {
    const size_t end = text.find('\n', start);
    std::string line =
        text.substr(start, end == std::string::npos ? std::string::npos
                                                    : end - start);
    if (!line.empty() && line.back() == '\r') line.pop_back();
    if (!line.empty()) lines.push_back(std::move(line));
    if (end == std::string::npos) break;
    start = end + 1;
  }
  return lines;
}

std::vector<std::string> SplitCsvLine(const std::string& line) {
  std::vector<std::string> cols;
  std::string cur;
  bool in_quotes = false;
  for (size_t i = 0; i < line.size(); ++i) {
    const char c = line[i];
    if (in_quotes) {
      if (c == '"') {
        if (i + 1 < line.size() && line[i + 1] == '"') {
          cur.push_back('"');
          ++i;
        } else {
          in_quotes = false;
        }
      } else {
        cur.push_back(c);
      }
    } else if (c == '"') {
      in_quotes = true;
    } else if (c == ',') {
      cols.push_back(std::move(cur));
      cur.clear();
    } else {
      cur.push_back(c);
    }
  }
  cols.push_back(std::move(cur));
  return cols;
}

TEST(PodOfflineTest, EmbeddedSchemaCsvTextCompressionAndFilters) {
  const auto schemas = MakeSchemas();
  const std::string topic = "/imu,raw";
  const std::string path = UniqueName("embedded.mcap");
  ScopedPath cleanup(path);
  ScopedEnv cache_env("CYBER_POD_SCHEMA_DIR", "");

  constexpr uint64_t kBase = 1797580800123456789ULL;
  std::vector<MessageDef> messages;
  for (int i = 0; i < 5; ++i) {
    PodA msg{};
    msg.timestamp_ns = kBase + static_cast<uint64_t>(i) * 1000ULL;
    msg.seq = static_cast<uint32_t>(100 + i);
    msg.flags = static_cast<uint32_t>(i);
    msg.ax = 0.5f * static_cast<float>(i + 1);
    msg.ay = -0.25f;
    messages.push_back({0, static_cast<uint32_t>(i), kBase + i * 100ULL,
                        kBase + i * 100ULL + 5ULL,
                        MakeWireA(schemas.a, msg)});
  }
  ASSERT_TRUE(BuildMcap(path, McapCompression::kZstd,
                        {{schemas.a.name, kPodMcapSchemaEncoding, schemas.json_a}},
                        {{topic, kPodMcapMessageEncoding, 0, {}}}, messages));

  PodDecodeOptions csv;
  csv.input_file = path;
  csv.channel = topic;
  csv.field = "timestamp_ns";
  csv.format = PodDecodeFormat::kCsv;
  auto rr = RunDecode(csv);
  EXPECT_FALSE(rr.result.fatal) << rr.err;
  EXPECT_EQ(rr.result.decoded, 5u);
  EXPECT_EQ(rr.result.failed, 0u);
  const auto lines = SplitLines(rr.out);
  ASSERT_EQ(lines.size(), 6u);
  EXPECT_EQ(lines[0], "log_time_ns,publish_time_ns,topic,field,value");
  const auto cols = SplitCsvLine(lines[1]);
  ASSERT_EQ(cols.size(), 5u);
  EXPECT_EQ(cols[0], std::to_string(kBase));
  EXPECT_EQ(cols[1], std::to_string(kBase + 5ULL));
  EXPECT_EQ(cols[2], topic);
  EXPECT_EQ(cols[3], "timestamp_ns");
  EXPECT_EQ(cols[4], std::to_string(kBase));
  EXPECT_NE(lines[1].find("\"/imu,raw\""), std::string::npos);
  const auto last_cols = SplitCsvLine(lines[5]);
  EXPECT_EQ(last_cols[4], std::to_string(kBase + 4000ULL));

  PodDecodeOptions text;
  text.input_file = path;
  text.channel = topic;
  rr = RunDecode(text);
  EXPECT_EQ(rr.result.decoded, 5u);
  EXPECT_NE(rr.out.find("timestamp_ns"), std::string::npos);
  EXPECT_NE(rr.out.find("seq"), std::string::npos);
  EXPECT_NE(rr.out.find(std::to_string(kBase)), std::string::npos);

  PodDecodeOptions text_field;
  text_field.input_file = path;
  text_field.channel = topic;
  text_field.field = "ax";
  rr = RunDecode(text_field);
  EXPECT_EQ(rr.result.decoded, 5u);
  EXPECT_NE(rr.out.find("value=0.5"), std::string::npos);
  EXPECT_NE(rr.out.find("value=2.5"), std::string::npos);

  PodDecodeOptions filtered;
  filtered.input_file = path;
  filtered.channel = topic;
  filtered.format = PodDecodeFormat::kCsv;
  filtered.field = "seq";
  filtered.has_begin_ns = true;
  filtered.begin_ns = kBase + 100ULL;
  filtered.has_end_ns = true;
  filtered.end_ns = kBase + 200ULL;
  rr = RunDecode(filtered);
  EXPECT_EQ(rr.result.decoded, 2u);
  EXPECT_EQ(SplitLines(rr.out).size(), 3u);

  PodDecodeOptions limited = filtered;
  limited.has_limit = true;
  limited.limit = 1;
  rr = RunDecode(limited);
  EXPECT_EQ(rr.result.decoded, 1u);
  EXPECT_EQ(SplitLines(rr.out).size(), 2u);

  PodDecodeOptions bad_range;
  bad_range.input_file = path;
  bad_range.has_begin_ns = true;
  bad_range.begin_ns = 100;
  bad_range.has_end_ns = true;
  bad_range.end_ns = 50;
  rr = RunDecode(bad_range);
  EXPECT_TRUE(rr.result.fatal);
  EXPECT_NE(rr.err.find("--begin-ns"), std::string::npos);

  PodDecodeOptions missing_field;
  missing_field.input_file = path;
  missing_field.format = PodDecodeFormat::kCsv;
  rr = RunDecode(missing_field);
  EXPECT_TRUE(rr.result.fatal);

  PodDecodeOptions plot_no_channel;
  plot_no_channel.input_file = path;
  plot_no_channel.format = PodDecodeFormat::kPlot;
  plot_no_channel.field = "seq";
  rr = RunDecode(plot_no_channel);
  EXPECT_TRUE(rr.result.fatal);

  PodDecodeOptions bad_field;
  bad_field.input_file = path;
  bad_field.channel = topic;
  bad_field.field = "seq[0]";
  bad_field.format = PodDecodeFormat::kCsv;
  rr = RunDecode(bad_field);
  EXPECT_EQ(rr.result.decoded, 0u);
  EXPECT_EQ(rr.result.failed, 5u);
  EXPECT_NE(rr.err.find("failed=5"), std::string::npos);
}

TEST(PodOfflineTest, RawMcapExplicitSchemaReadOnlyCacheAndLegacy) {
  const auto schemas = MakeSchemas();
  const std::string topic = "/raw";
  const std::string path = UniqueName("raw.mcap");
  const std::string schema_path = UniqueName("schema.json");
  const std::string cache_dir = UniqueName("cache");
  ScopedPath cleanup_path(path);
  ScopedPath cleanup_schema(schema_path);
  ScopedPath cleanup_cache(cache_dir);
  std::error_code ec;
  std::filesystem::create_directories(cache_dir, ec);
  ASSERT_FALSE(ec);
  ASSERT_TRUE(WriteTextFile(schema_path, schemas.json_a));
  ScopedEnv cache_env("CYBER_POD_SCHEMA_DIR", cache_dir);

  PodA msg{};
  msg.timestamp_ns = 987654321012345678ULL;
  msg.seq = 77;
  msg.ax = 1.5f;
  const std::string wire = MakeWireA(schemas.a, msg);
  const std::vector<MessageDef> messages = {
      {0, 1, 1000, 1001, wire}, {0, 2, 2000, 2001, wire}};

  ASSERT_TRUE(BuildMcap(path, McapCompression::kNone, {},
                        {{topic, kPodMcapMessageEncoding, -1, {}}}, messages));

  PodDecodeOptions opts;
  opts.input_file = path;
  opts.channel = topic;
  opts.field = "timestamp_ns";
  opts.format = PodDecodeFormat::kCsv;
  auto rr = RunDecode(opts);
  EXPECT_EQ(rr.result.decoded, 0u);
  EXPECT_EQ(rr.result.failed, 2u);
  EXPECT_NE(rr.err.find("schema not found"), std::string::npos);
  EXPECT_TRUE(std::filesystem::is_empty(cache_dir));

  opts.schema_file = schema_path;
  rr = RunDecode(opts);
  EXPECT_EQ(rr.result.decoded, 2u) << rr.err;
  EXPECT_EQ(rr.result.failed, 0u);
  const auto lines = SplitLines(rr.out);
  ASSERT_EQ(lines.size(), 3u);
  EXPECT_EQ(SplitCsvLine(lines[1])[4], "987654321012345678");
  EXPECT_TRUE(std::filesystem::is_empty(cache_dir));

  opts.schema_file.clear();
  const std::string cache_file =
      cache_dir + "/" + FormatPodHexU64(schemas.a.type_hash) + "_" +
      FormatPodHexU64(schemas.a.layout_hash) + ".json";
  ASSERT_TRUE(WriteTextFile(cache_file, schemas.json_a));
  rr = RunDecode(opts);
  EXPECT_EQ(rr.result.decoded, 2u) << rr.err;
  EXPECT_EQ(rr.result.failed, 0u);
  size_t cache_files = 0;
  for (const auto& entry : std::filesystem::directory_iterator(cache_dir)) {
    (void)entry;
    ++cache_files;
  }
  EXPECT_EQ(cache_files, 1u);

  // Legacy .record compatibility via explicit schema and local cache.
  const std::string record_path = UniqueName("legacy.record");
  ScopedPath cleanup_record(record_path);
  {
    proto::Header header = HeaderBuilder::GetHeaderWithSegmentParams(0, 0);
    RecordWriter writer(header);
    ASSERT_TRUE(writer.Open(record_path));
    ASSERT_TRUE(writer.WriteChannel(topic, schemas.a.name, ""));
    ASSERT_TRUE(writer.WriteMessage(topic, wire, 3000));
    ASSERT_TRUE(writer.WriteMessage(topic, wire, 4000));
    writer.Close();
  }
  opts.input_file = record_path;
  opts.schema_file.clear();
  std::filesystem::remove(cache_file, ec);
  rr = RunDecode(opts);
  EXPECT_EQ(rr.result.decoded, 0u);
  EXPECT_EQ(rr.result.failed, 2u);

  opts.schema_file = schema_path;
  rr = RunDecode(opts);
  EXPECT_EQ(rr.result.decoded, 2u) << rr.err;
  const auto rec_lines = SplitLines(rr.out);
  ASSERT_EQ(rec_lines.size(), 3u);
  EXPECT_EQ(SplitCsvLine(rec_lines[1])[0], "3000");
  EXPECT_EQ(SplitCsvLine(rec_lines[1])[1], "3000");
  EXPECT_TRUE(std::filesystem::is_empty(cache_dir));

  opts.schema_file.clear();
  ASSERT_TRUE(WriteTextFile(cache_file, schemas.json_a));
  rr = RunDecode(opts);
  EXPECT_EQ(rr.result.decoded, 2u) << rr.err;
  EXPECT_EQ(rr.result.failed, 0u);

  PodDecodeOptions wrong_channel = opts;
  wrong_channel.channel = "/missing";
  rr = RunDecode(wrong_channel);
  EXPECT_EQ(rr.result.decoded, 0u);
}

TEST(PodOfflineTest, ConflictsAmbiguityTruncationAndNonPod) {
  const auto schemas = MakeSchemas();
  ScopedEnv cache_env("CYBER_POD_SCHEMA_DIR", "");

  PodA pa{};
  pa.timestamp_ns = 42;
  pa.seq = 9;
  PodB pb{};
  pb.timestamp_ns = 43;
  pb.seq = 10;
  const std::string wire_a = MakeWireA(schemas.a, pa);
  const std::string wire_b = MakeWireB(schemas.b, pb);
  const std::string wire_legacy =
      MakeWireA(schemas.a, pa, /*override_reserved=*/true, 0);

  const std::string path = UniqueName("conflicts.mcap");
  ScopedPath cleanup(path);
  const std::vector<SchemaDef> schemas_def = {
      {schemas.a.name, kPodMcapSchemaEncoding, schemas.json_a},
      {schemas.a.name, kPodMcapSchemaEncoding, schemas.json_b}};
  const std::vector<ChannelDef> channels = {
      {"/conflict", kPodMcapMessageEncoding, 0, {}},  // links A, gets B
      {"/unlinked", kPodMcapMessageEncoding, -1, {}},  // matches A by fingerprint
      {"/ambiguous", kPodMcapMessageEncoding, -1, {}},  // legacy wire, A+B
      {"/truncated", kPodMcapMessageEncoding, 0, {}},
      {"/nonpod", kPodMcapMessageEncoding, -1, {}},
      {"/opaque", kPodMcapMessageEncoding, -1, {}}};
  std::string opaque_wire =
      MakeWireA(schemas.a, pa, /*override_reserved=*/true,
                kPodOpaqueLayoutHash);
  const std::vector<MessageDef> messages = {
      {0, 1, 100, 100, wire_b},
      {1, 1, 101, 101, wire_a},
      {2, 1, 102, 102, wire_legacy},
      {3, 1, 103, 103, wire_a.substr(0, wire_a.size() - 4)},
      {4, 1, 104, 104, std::string("not pod payload at all")},
      {5, 1, 105, 105, opaque_wire}};
  ASSERT_TRUE(BuildMcap(path, McapCompression::kNone, schemas_def, channels,
                        messages));

  PodDecodeOptions opts;
  opts.input_file = path;
  opts.channel = "/conflict";
  opts.field = "seq";
  opts.format = PodDecodeFormat::kCsv;
  auto rr = RunDecode(opts);
  EXPECT_EQ(rr.result.decoded, 0u);
  EXPECT_EQ(rr.result.failed, 1u);
  EXPECT_NE(rr.err.find("conflict"), std::string::npos);
  EXPECT_TRUE(rr.out.empty());

  opts.channel = "/unlinked";
  rr = RunDecode(opts);
  EXPECT_EQ(rr.result.decoded, 1u) << rr.err;
  EXPECT_EQ(rr.result.failed, 0u);
  EXPECT_NE(rr.out.find(",seq,9"), std::string::npos);
  EXPECT_TRUE(message::PodSchemaRegistry::Instance()->ListAll().empty());

  opts.channel = "/ambiguous";
  rr = RunDecode(opts);
  EXPECT_EQ(rr.result.decoded, 0u);
  EXPECT_EQ(rr.result.failed, 1u);
  EXPECT_NE(rr.err.find("ambiguous"), std::string::npos);

  opts.channel = "/truncated";
  rr = RunDecode(opts);
  EXPECT_EQ(rr.result.decoded, 0u);
  EXPECT_EQ(rr.result.failed, 1u);
  EXPECT_NE(rr.err.find("truncated"), std::string::npos);

  opts.channel = "/nonpod";
  rr = RunDecode(opts);
  EXPECT_EQ(rr.result.decoded, 0u);
  EXPECT_EQ(rr.result.failed, 1u);
  EXPECT_NE(rr.err.find("non-POD"), std::string::npos);

  opts.channel = "/opaque";
  rr = RunDecode(opts);
  EXPECT_EQ(rr.result.decoded, 0u);
  EXPECT_EQ(rr.result.failed, 1u);
  EXPECT_NE(rr.err.find("opaque"), std::string::npos);

  // Non-POD channel without -c is skipped rather than counted as a failure.
  PodDecodeOptions all = opts;
  all.channel = "/unlinked";
  rr = RunDecode(all);
  EXPECT_EQ(rr.result.decoded, 1u);

  // Explicit schema that conflicts with the wire must not be bypassed.
  const std::string raw_path = UniqueName("explicit_conflict.mcap");
  ScopedPath cleanup_raw(raw_path);
  ASSERT_TRUE(BuildMcap(
      raw_path, McapCompression::kNone, {},
      {{"/raw", kPodMcapMessageEncoding, -1, {}}},
      {{0, 1, 100, 100, wire_a}}));
  const std::string schema_b_path = UniqueName("schema_b.json");
  ScopedPath cleanup_schema_b(schema_b_path);
  ASSERT_TRUE(WriteTextFile(schema_b_path, schemas.json_b));
  PodDecodeOptions raw;
  raw.input_file = raw_path;
  raw.channel = "/raw";
  raw.field = "seq";
  raw.format = PodDecodeFormat::kCsv;
  raw.schema_file = schema_b_path;
  rr = RunDecode(raw);
  EXPECT_EQ(rr.result.decoded, 0u);
  EXPECT_EQ(rr.result.failed, 1u);
  EXPECT_NE(rr.err.find("conflict"), std::string::npos);
}

TEST(PodOfflineTest, RejectsEmptyFieldSchemaWithForgedLayout) {
  const auto schemas = MakeSchemas();
  ScopedEnv cache_env("CYBER_POD_SCHEMA_DIR", "");

  PodSchemaDesc forged;
  forged.name = schemas.a.name;
  forged.version = schemas.a.version;
  forged.type_hash = schemas.a.type_hash;
  forged.size = schemas.a.size;
  forged.align = schemas.a.align;
  forged.layout_hash = 0x123456789abcdef0ULL;
  ASSERT_NE(forged.layout_hash, kPodOpaqueLayoutHash);
  std::string serialized;
  EXPECT_FALSE(SerializePodSchemaJson(forged, &serialized));
  const std::string forged_json =
      "{\"schema_format\":1,\"name\":\"" + forged.name + "\","
      "\"version\":" + std::to_string(forged.version) + ","
      "\"type_hash\":\"" + FormatPodHexU64(forged.type_hash) + "\","
      "\"layout_hash\":\"" + FormatPodHexU64(forged.layout_hash) + "\","
      "\"size\":" + std::to_string(forged.size) + ","
      "\"align\":" + std::to_string(forged.align) + ","
      "\"endian\":\"little\",\"fields\":[]}";

  PodA pa{};
  pa.timestamp_ns = 123;
  pa.seq = 7;
  const std::string wire = MakeWire(forged, &pa, sizeof(pa));

  const std::string path = UniqueName("empty_fields.mcap");
  ScopedPath cleanup(path);
  ASSERT_TRUE(BuildMcap(
      path, McapCompression::kNone,
      {{forged.name, kPodMcapSchemaEncoding, forged_json}},
      {{"/forged", kPodMcapMessageEncoding, 0, {}}},
      {{0, 1, 100, 100, wire}}));

  PodDecodeOptions text;
  text.input_file = path;
  text.channel = "/forged";
  auto rr = RunDecode(text);
  EXPECT_EQ(rr.result.decoded, 0u);
  EXPECT_EQ(rr.result.failed, 1u);
  EXPECT_TRUE(rr.out.empty());

  PodDecodeOptions csv = text;
  csv.field = "seq";
  csv.format = PodDecodeFormat::kCsv;
  rr = RunDecode(csv);
  EXPECT_EQ(rr.result.decoded, 0u);
  EXPECT_EQ(rr.result.failed, 1u);
  EXPECT_TRUE(rr.out.empty());

  // Explicit schema binding must reject the same forged empty schema.
  const std::string raw_path = UniqueName("empty_fields_raw.mcap");
  ScopedPath cleanup_raw(raw_path);
  ASSERT_TRUE(BuildMcap(
      raw_path, McapCompression::kNone, {},
      {{"/raw", kPodMcapMessageEncoding, -1, {}}},
      {{0, 1, 100, 100, wire}}));
  const std::string schema_path = UniqueName("empty_fields.json");
  ScopedPath cleanup_schema(schema_path);
  ASSERT_TRUE(WriteTextFile(schema_path, forged_json));
  PodDecodeOptions explicit_text = text;
  explicit_text.input_file = raw_path;
  explicit_text.channel = "/raw";
  explicit_text.schema_file = schema_path;
  rr = RunDecode(explicit_text);
  EXPECT_EQ(rr.result.decoded, 0u);
  EXPECT_TRUE(rr.result.fatal);
  EXPECT_TRUE(rr.out.empty());
  PodDecodeOptions explicit_csv = csv;
  explicit_csv.input_file = raw_path;
  explicit_csv.channel = "/raw";
  explicit_csv.schema_file = schema_path;
  rr = RunDecode(explicit_csv);
  EXPECT_EQ(rr.result.decoded, 0u);
  EXPECT_TRUE(rr.result.fatal);
  EXPECT_TRUE(rr.out.empty());
}

TEST(PodOfflineTest, PlotRejectsMixedLayoutsAndBoundsTo4096) {
  const auto schemas = MakeSchemas();
  ScopedEnv cache_env("CYBER_POD_SCHEMA_DIR", "");

  PodA pa{};
  pa.seq = 1;
  PodB pb{};
  pb.seq = 2;
  const std::string wire_a = MakeWireA(schemas.a, pa);
  const std::string wire_b = MakeWireB(schemas.b, pb);

  const std::string mixed_path = UniqueName("mixed_plot.mcap");
  ScopedPath cleanup_mixed(mixed_path);
  ASSERT_TRUE(BuildMcap(
      mixed_path, McapCompression::kNone,
      {{schemas.a.name, kPodMcapSchemaEncoding, schemas.json_a},
       {schemas.a.name, kPodMcapSchemaEncoding, schemas.json_b}},
      {{"/plot", kPodMcapMessageEncoding, -1, {}}},
      {{0, 1, 100, 100, wire_a}, {0, 2, 200, 200, wire_b}}));

  PodDecodeOptions plot;
  plot.input_file = mixed_path;
  plot.channel = "/plot";
  plot.field = "seq";
  plot.format = PodDecodeFormat::kPlot;
  auto rr = RunDecode(plot);
  EXPECT_TRUE(rr.result.fatal);
  EXPECT_NE(rr.result.error.find("mixed POD layouts"), std::string::npos);
  EXPECT_NE(rr.err.find("mixed POD layouts"), std::string::npos);

  const std::string many_path = UniqueName("many_plot.mcap");
  ScopedPath cleanup_many(many_path);
  std::vector<MessageDef> messages;
  messages.reserve(4100);
  for (int i = 0; i < 4100; ++i) {
    PodA msg{};
    msg.timestamp_ns = static_cast<uint64_t>(i) * 10ULL;
    msg.seq = static_cast<uint32_t>(i + 1);
    messages.push_back({0, static_cast<uint32_t>(i), static_cast<uint64_t>(i),
                        static_cast<uint64_t>(i),
                        MakeWireA(schemas.a, msg)});
  }
  ASSERT_TRUE(BuildMcap(
      many_path, McapCompression::kNone,
      {{schemas.a.name, kPodMcapSchemaEncoding, schemas.json_a}},
      {{"/many", kPodMcapMessageEncoding, 0, {}}}, messages));
  plot.input_file = many_path;
  plot.channel = "/many";
  rr = RunDecode(plot);
  EXPECT_FALSE(rr.result.fatal) << rr.err;
  EXPECT_EQ(rr.result.decoded, 4100u);
  EXPECT_EQ(rr.result.failed, 0u);
  EXPECT_NE(rr.out.find("N=4096"), std::string::npos);
  EXPECT_NE(rr.out.find("last=4100"), std::string::npos);

  // Empty/missing input file is a fatal error with no decoded data.
  PodDecodeOptions missing;
  missing.input_file = UniqueName("does_not_exist.mcap");
  missing.out = nullptr;
  rr = RunDecode(missing);
  EXPECT_TRUE(rr.result.fatal);
  EXPECT_EQ(rr.result.decoded, 0u);
  EXPECT_NE(rr.err.find("decode failed"), std::string::npos);
}

}  // namespace
}  // namespace record
}  // namespace cyber
}  // namespace apollo
