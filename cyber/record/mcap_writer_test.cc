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
#include <unistd.h>

#include <cstdio>
#include <fstream>
#include <string>
#include <vector>

#include "cyber/proto/proto_desc.pb.h"
#include "cyber/proto/unit_test.pb.h"
#include "cyber/record/record_writer.h"
#include "gtest/gtest.h"

namespace apollo {
namespace cyber {
namespace record {

namespace {

void RunRoundTripWithCompression(McapCompression comp, const std::string& tag) {
  const std::string path =
      "/tmp/cyber_v11_mcap_" + tag + "_" + std::to_string(::getpid()) + ".mcap";

  McapWriterOptions opts;
  opts.compression = comp;
  opts.chunk_size_bytes = 256;  // Force multiple chunks

  McapWriter writer;
  ASSERT_TRUE(writer.Open(path, opts));
  const uint16_t sid =
      writer.AddSchema("apollo.cyber.proto.Chatter", "protobuf", "dummy_fds");
  ASSERT_GT(sid, 0u);
  const uint16_t cid = writer.AddChannel(
      "/v11/chatter", "protobuf", sid, {{"qos", "reliable"}});
  ASSERT_GT(cid, 0u);

  for (uint32_t i = 0; i < 20; ++i) {
    const std::string payload = "cyber_v11_mcap_payload_" + std::to_string(i);
    const uint64_t ts =
        1700000000000000000ULL + static_cast<uint64_t>(i) * 1000000ULL;
    ASSERT_TRUE(writer.WriteMessage(cid, i + 1, ts, ts, payload.data(),
                                    payload.size()));
  }
  ASSERT_TRUE(writer.Close());

  McapReader reader;
  std::string err;
  ASSERT_TRUE(reader.OpenAndReadAll(path, &err)) << err;
  EXPECT_EQ(reader.profile(), "cyber");
  EXPECT_EQ(reader.library(), "CyberRT-V11");
  EXPECT_TRUE(reader.data_crc_valid());
  EXPECT_TRUE(reader.footer_crc_valid());
  EXPECT_EQ(reader.schemas().size(), 1u);
  EXPECT_EQ(reader.channels().size(), 1u);
  EXPECT_EQ(reader.channels().at(cid).topic, "/v11/chatter");
  EXPECT_EQ(reader.channels().at(cid).metadata.at("qos"), "reliable");
  ASSERT_EQ(reader.messages().size(), 20u);
  EXPECT_EQ(reader.messages()[0].data, "cyber_v11_mcap_payload_0");
  EXPECT_EQ(reader.messages()[19].data, "cyber_v11_mcap_payload_19");
  EXPECT_EQ(reader.statistics().message_count, 20u);
  EXPECT_GE(reader.statistics().chunk_count, 2u);
  EXPECT_EQ(reader.statistics().channel_message_counts.at(cid), 20u);

  std::remove(path.c_str());
}

std::string BuildChatterProtoDesc() {
  google::protobuf::FileDescriptorProto fdp;
  apollo::cyber::proto::Chatter::descriptor()->file()->CopyTo(&fdp);
  std::string fdp_bytes;
  fdp.SerializeToString(&fdp_bytes);
  apollo::cyber::proto::ProtoDesc pd;
  pd.set_desc(fdp_bytes);
  std::string out;
  pd.SerializeToString(&out);
  return out;
}

}  // namespace

TEST(McapWriterTest, RoundTripUncompressed) {
  RunRoundTripWithCompression(McapCompression::kNone, "none");
}

TEST(McapWriterTest, RoundTripZstd) {
  RunRoundTripWithCompression(McapCompression::kZstd, "zstd");
}

TEST(McapWriterTest, RoundTripLz4) {
  RunRoundTripWithCompression(McapCompression::kLz4, "lz4");
}

TEST(McapWriterTest, ConvertCyberRecordToMcapWithValidFileDescriptorSet) {
  const std::string rec_path =
      "/tmp/cyber_v11_src_" + std::to_string(::getpid()) + ".record";
  const std::string mcap_path =
      "/tmp/cyber_v11_dst_" + std::to_string(::getpid()) + ".mcap";

  {
    RecordWriter rw;
    rw.SetSizeOfFileSegmentation(0);
    rw.SetIntervalOfFileSegmentation(0);
    ASSERT_TRUE(rw.Open(rec_path));
    ASSERT_TRUE(rw.WriteChannel("/sensor/chatter", "apollo.cyber.proto.Chatter",
                                BuildChatterProtoDesc()));
    for (int i = 0; i < 5; ++i) {
      apollo::cyber::proto::Chatter msg;
      msg.set_timestamp(1000 + i);
      msg.set_seq(i);
      msg.set_content("frame_" + std::to_string(i));
      std::string raw;
      ASSERT_TRUE(msg.SerializeToString(&raw));
      ASSERT_TRUE(rw.WriteMessage("/sensor/chatter", raw,
                                  1700000000000000000ULL + i * 1000ULL));
    }
    rw.Close();
  }

  std::string err;
  McapWriterOptions opts;
  opts.compression = McapCompression::kZstd;
  ASSERT_TRUE(ConvertRecordToMcap(rec_path, mcap_path, opts, &err)) << err;

  McapReader reader;
  ASSERT_TRUE(reader.OpenAndReadAll(mcap_path, &err)) << err;
  EXPECT_TRUE(reader.data_crc_valid());
  EXPECT_TRUE(reader.footer_crc_valid());
  ASSERT_EQ(reader.schemas().size(), 1u);

  // Verify the MCAP schema data is a standard google::protobuf::FileDescriptorSet.
  const auto& schema = reader.schemas().begin()->second;
  EXPECT_EQ(schema.name, "apollo.cyber.proto.Chatter");
  EXPECT_EQ(schema.encoding, "protobuf");
  google::protobuf::FileDescriptorSet fds;
  ASSERT_TRUE(fds.ParseFromString(schema.data));
  ASSERT_GE(fds.file_size(), 1);
  EXPECT_EQ(fds.file(0).name(),
            apollo::cyber::proto::Chatter::descriptor()->file()->name());

  ASSERT_EQ(reader.messages().size(), 5u);
  EXPECT_EQ(reader.statistics().message_count, 5u);

  apollo::cyber::proto::Chatter decoded;
  ASSERT_TRUE(decoded.ParseFromString(reader.messages()[4].data));
  EXPECT_EQ(decoded.seq(), 4u);
  EXPECT_EQ(decoded.content(), "frame_4");

  std::remove(rec_path.c_str());
  std::remove(mcap_path.c_str());
}

TEST(McapWriterTest, RejectsCorruptedCrcAndMalformedFiles) {
  const std::string path =
      "/tmp/cyber_v11_corrupt_" + std::to_string(::getpid()) + ".mcap";

  // 1. Write a valid file, flip a byte in the data section, verify CRC fails.
  {
    McapWriter w;
    ASSERT_TRUE(w.Open(path));
    uint16_t cid = w.AddChannel("/test", "protobuf", 0);
    std::string payload = "hello_mcap_integrity";
    ASSERT_TRUE(w.WriteMessage(cid, 1, 100, 100, payload.data(), payload.size()));
    ASSERT_TRUE(w.Close());
  }
  {
    std::fstream f(path, std::ios::binary | std::ios::in | std::ios::out);
    ASSERT_TRUE(f.is_open());
    f.seekg(24);
    char b = 0;
    f.read(&b, 1);
    b ^= 0x5A;
    f.seekp(24);
    f.write(&b, 1);
    f.close();
  }
  McapReader reader;
  std::string err;
  EXPECT_FALSE(reader.OpenAndReadAll(path, &err));

  // 2. File with only leading + trailing magic (missing Header/DataEnd/Footer).
  {
    const uint8_t magic[8] = {0x89, 0x4D, 0x43, 0x41, 0x50, 0x30, 0x0D, 0x0A};
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    f.write(reinterpret_cast<const char*>(magic), 8);
    f.write(reinterpret_cast<const char*>(magic), 8);
    f.close();
  }
  EXPECT_FALSE(reader.OpenAndReadAll(path, &err));

  // 3. Crafted record with huge rlen (unsigned overflow attempt).
  {
    const uint8_t magic[8] = {0x89, 0x4D, 0x43, 0x41, 0x50, 0x30, 0x0D, 0x0A};
    std::vector<uint8_t> crafted(magic, magic + 8);
    crafted.push_back(0x01);  // Header opcode
    for (int i = 0; i < 8; ++i) crafted.push_back(0xFF);  // UINT64_MAX length
    crafted.insert(crafted.end(), magic, magic + 8);
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    f.write(reinterpret_cast<const char*>(crafted.data()), crafted.size());
    f.close();
  }
  EXPECT_FALSE(reader.OpenAndReadAll(path, &err));

  std::remove(path.c_str());
}

}  // namespace record
}  // namespace cyber
}  // namespace apollo
