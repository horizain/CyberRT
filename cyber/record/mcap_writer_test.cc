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
#include <google/protobuf/dynamic_message.h>
#include <unistd.h>

#include <cstdio>
#include <fstream>
#include <string>
#include <vector>

#include "cyber/proto/proto_desc.pb.h"
#include "cyber/proto/topology_change.pb.h"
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


TEST(McapWriterTest, BuildProtobufFileDescriptorSetTransitiveDepsAndDynamicDecode) {
  const std::string path =
      "/tmp/cyber_v11_fds_foxglove_" + std::to_string(::getpid()) + ".mcap";
  std::remove(path.c_str());

  // ChangeMsg (topology_change.proto) -> RoleAttributes (role_attributes.proto)
  // -> QosProfile (qos_profile.proto): 3-level transitive dependency chain.
  McapWriter writer;
  ASSERT_TRUE(writer.Open(path));
  const uint16_t sid1 = writer.AddProtobufSchema<apollo::cyber::proto::ChangeMsg>();
  ASSERT_GT(sid1, 0u);
  // Second registration of the same type must deduplicate to the same schema_id.
  const uint16_t sid2 =
      writer.AddProtobufSchemaByName("apollo.cyber.proto.ChangeMsg");
  EXPECT_EQ(sid1, sid2);

  const uint16_t cid = writer.AddChannel("/v11/topology", "protobuf", sid1);
  ASSERT_GT(cid, 0u);

  apollo::cyber::proto::ChangeMsg msg;
  msg.set_timestamp(1700000123ULL);
  msg.set_change_type(apollo::cyber::proto::CHANGE_NODE);
  msg.set_operate_type(apollo::cyber::proto::OPT_JOIN);
  msg.mutable_role_attr()->set_node_name("foxglove_test_node");
  msg.mutable_role_attr()->mutable_qos_profile()->set_depth(16);
  ASSERT_TRUE(writer.WriteProtobufMessage(cid, 1, 1700000123ULL, 1700000123ULL,
                                          msg));
  ASSERT_TRUE(writer.Close());

  McapReader reader;
  std::string err;
  ASSERT_TRUE(reader.OpenAndReadAll(path, &err)) << err;
  EXPECT_TRUE(reader.data_crc_valid());
  EXPECT_TRUE(reader.footer_crc_valid());
  ASSERT_EQ(reader.schemas().size(), 1u);
  const auto& schema = reader.schemas().at(sid1);
  EXPECT_EQ(schema.name, "apollo.cyber.proto.ChangeMsg");
  EXPECT_EQ(schema.encoding, "protobuf");

  // Reconstruct a brand-new DescriptorPool from schema.data (exact Foxglove flow).
  google::protobuf::FileDescriptorSet fds;
  ASSERT_TRUE(fds.ParseFromString(schema.data));
  ASSERT_GE(fds.file_size(), 3);

  google::protobuf::DescriptorPool dynamic_pool;
  int idx_qos = -1, idx_role = -1, idx_topo = -1;
  for (int i = 0; i < fds.file_size(); ++i) {
    const auto& fp = fds.file(i);
    if (fp.name().find("qos_profile.proto") != std::string::npos) idx_qos = i;
    if (fp.name().find("role_attributes.proto") != std::string::npos) idx_role = i;
    if (fp.name().find("topology_change.proto") != std::string::npos) idx_topo = i;
    // BuildFile requires dependencies to already be present in topological order!
    ASSERT_NE(dynamic_pool.BuildFile(fp), nullptr) << "Failed on " << fp.name();
  }
  EXPECT_GE(idx_qos, 0);
  EXPECT_GT(idx_role, idx_qos);
  EXPECT_GT(idx_topo, idx_role);

  const auto* dyn_desc =
      dynamic_pool.FindMessageTypeByName("apollo.cyber.proto.ChangeMsg");
  ASSERT_NE(dyn_desc, nullptr);
  google::protobuf::DynamicMessageFactory factory(&dynamic_pool);
  std::unique_ptr<google::protobuf::Message> dyn_msg(
      factory.GetPrototype(dyn_desc)->New());
  ASSERT_EQ(reader.messages().size(), 1u);
  ASSERT_TRUE(dyn_msg->ParseFromString(reader.messages()[0].data));

  const auto* refl = dyn_msg->GetReflection();
  const auto* role_field = dyn_desc->FindFieldByName("role_attr");
  ASSERT_NE(role_field, nullptr);
  const auto& role_msg = refl->GetMessage(*dyn_msg, role_field);
  const auto* role_desc = role_msg.GetDescriptor();
  const auto* role_refl = role_msg.GetReflection();
  const auto* node_name_field = role_desc->FindFieldByName("node_name");
  ASSERT_NE(node_name_field, nullptr);
  EXPECT_EQ(role_refl->GetString(role_msg, node_name_field),
            "foxglove_test_node");
  const auto* qos_field = role_desc->FindFieldByName("qos_profile");
  ASSERT_NE(qos_field, nullptr);
  const auto& qos_msg = role_refl->GetMessage(role_msg, qos_field);
  const auto* depth_field = qos_msg.GetDescriptor()->FindFieldByName("depth");
  ASSERT_NE(depth_field, nullptr);
  EXPECT_EQ(qos_msg.GetReflection()->GetUInt32(qos_msg, depth_field), 16u);

  // Verify writer reuse resets protobuf_schema_ids_ across Open()/Close().
  const std::string path2 =
      "/tmp/cyber_v11_fds_reuse_" + std::to_string(::getpid()) + ".mcap";
  std::remove(path2.c_str());
  ASSERT_TRUE(writer.Open(path2));
  const uint16_t sid_reuse =
      writer.AddProtobufSchema<apollo::cyber::proto::ChangeMsg>();
  EXPECT_EQ(sid_reuse, 1u);
  ASSERT_TRUE(writer.Close());
  McapReader reader2;
  ASSERT_TRUE(reader2.OpenAndReadAll(path2, &err)) << err;
  EXPECT_EQ(reader2.schemas().size(), 1u);
  std::remove(path2.c_str());
  std::remove(path.c_str());
}

TEST(McapWriterTest, BuildProtobufFileDescriptorSetEdgeCasesAndWriteValidation) {
  std::string fds;
  EXPECT_FALSE(BuildProtobufFileDescriptorSet(nullptr, &fds));
  EXPECT_FALSE(BuildProtobufFileDescriptorSet(
      apollo::cyber::proto::Chatter::descriptor(), nullptr));
  EXPECT_FALSE(BuildProtobufFileDescriptorSetByName("", &fds));
  EXPECT_FALSE(BuildProtobufFileDescriptorSetByName("no.such.Message", &fds));
  EXPECT_TRUE(
      BuildProtobufFileDescriptorSetByName("apollo.cyber.proto.Chatter", &fds));
  EXPECT_FALSE(fds.empty());

  McapWriter closed_writer;
  EXPECT_EQ(closed_writer.AddProtobufSchema(nullptr), 0u);
  EXPECT_EQ(closed_writer.AddProtobufSchemaByName("apollo.cyber.proto.Chatter"),
            0u);
  apollo::cyber::proto::Chatter empty_msg;
  EXPECT_FALSE(closed_writer.WriteProtobufMessage(1, 1, 100, 100, empty_msg));

  const std::string path =
      "/tmp/cyber_v11_pb_edge_" + std::to_string(::getpid()) + ".mcap";
  std::remove(path.c_str());
  McapWriter writer;
  ASSERT_TRUE(writer.Open(path));
  const uint16_t sid =
      writer.AddProtobufSchema<apollo::cyber::proto::Chatter>();
  const uint16_t cid = writer.AddChannel("/v11/empty", "protobuf", sid);
  EXPECT_FALSE(writer.WriteProtobufMessage(0, 1, 100, 100, empty_msg));
  EXPECT_FALSE(writer.WriteProtobufMessage(999, 1, 100, 100, empty_msg));
  EXPECT_TRUE(writer.WriteProtobufMessage(cid, 1, 100, 100, empty_msg));
  ASSERT_TRUE(writer.Close());

  McapReader reader;
  std::string err;
  ASSERT_TRUE(reader.OpenAndReadAll(path, &err)) << err;
  ASSERT_EQ(reader.messages().size(), 1u);
  EXPECT_TRUE(reader.messages()[0].data.empty());
  std::remove(path.c_str());
}

}  // namespace record
}  // namespace cyber
}  // namespace apollo
