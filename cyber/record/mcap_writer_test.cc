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

#include <unistd.h>

#include <cstdio>
#include <string>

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
    const uint64_t ts = 1700000000000000000ULL + static_cast<uint64_t>(i) * 1000000ULL;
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

TEST(McapWriterTest, ConvertCyberRecordToMcap) {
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
                                "proto_desc_bytes"));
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
  ASSERT_EQ(reader.messages().size(), 5u);
  EXPECT_EQ(reader.statistics().message_count, 5u);

  apollo::cyber::proto::Chatter decoded;
  ASSERT_TRUE(decoded.ParseFromString(reader.messages()[4].data));
  EXPECT_EQ(decoded.seq(), 4u);
  EXPECT_EQ(decoded.content(), "frame_4");

  std::remove(rec_path.c_str());
  std::remove(mcap_path.c_str());
}

}  // namespace record
}  // namespace cyber
}  // namespace apollo
