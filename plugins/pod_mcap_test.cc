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

#include <unistd.h>

#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include <gtest/gtest.h>

#include "cyber/message/pod_schema.h"
#include "cyber/message/pod_traits.h"
#include "cyber/proto/unit_test.pb.h"
#include "cyber/record/mcap_reader.h"
#include "cyber/record/pod_mcap.h"
#include "cyber/service_discovery/zenoh_topology_beacon.h"
#include "cyber/tools/cyber_recorder/mcap_engine.h"
#include "cyber/transport/backend/transport_backend.h"

namespace pod_mcap_test {

struct LayoutA {
  uint32_t seq;
  float value;
};

struct LayoutB {
  uint32_t seq;
  double value;
  uint32_t tag;
};

struct ConflictPod {
  uint32_t seq;
  float value;
};

struct RemotePod {
  uint64_t timestamp_ns;
  uint32_t seq;
  float value;
};

struct AmbiguousLayoutA {
  uint32_t a;
  uint32_t b;
};

struct AmbiguousLayoutB {
  uint32_t b;
  uint32_t a;
};

}  // namespace pod_mcap_test

CYBER_DEFINE_POD_MESSAGE(pod_mcap_test::LayoutA, 1)
CYBER_DEFINE_POD_MESSAGE(pod_mcap_test::LayoutB, 1)
CYBER_DEFINE_POD_MESSAGE(pod_mcap_test::ConflictPod, 1)
CYBER_DEFINE_POD_MESSAGE(pod_mcap_test::RemotePod, 1)
CYBER_DEFINE_POD_MESSAGE(pod_mcap_test::AmbiguousLayoutA, 1)
CYBER_DEFINE_POD_MESSAGE(pod_mcap_test::AmbiguousLayoutB, 1)

namespace apollo {
namespace cyber {
namespace record {
namespace {

using message::PodSchemaDesc;
using message::PodSchemaLookupStatus;
using message::PodSchemaRegistry;

struct ScopedEnvVar {
  std::string name;
  bool had = false;
  std::string old;
  ScopedEnvVar(const std::string& n, const std::string& v) : name(n) {
    const char* cur = std::getenv(name.c_str());
    if (cur != nullptr) {
      had = true;
      old = cur;
    }
    setenv(name.c_str(), v.c_str(), 1);
  }
  ~ScopedEnvVar() {
    if (had) {
      setenv(name.c_str(), old.c_str(), 1);
    } else {
      unsetenv(name.c_str());
    }
  }
};

std::string TempPath(const std::string& tag) {
  const char* out = std::getenv("OUT");
  static int counter = 0;
  const std::string dir = (out != nullptr && out[0] != '\0') ? out : ".";
  return dir + "/pod_mcap_test_" + std::to_string(::getpid()) + "_" +
         std::to_string(counter++) + "_" + tag + ".mcap";
}

bool WaitFor(const std::function<bool()>& pred, int timeout_ms = 1000) {
  for (int i = 0; i < timeout_ms; i += 5) {
    if (pred()) return true;
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  return pred();
}

template <typename T>
std::string MakePodWire(const T& msg) {
  std::vector<uint8_t> buf(message::PodWireAllocSize<T>());
  if (!message::WritePodInBuffer<T>(buf.data(), buf.size(), msg)) return {};
  return std::string(reinterpret_cast<const char*>(buf.data()), buf.size());
}

std::string MakeManualPodWire(uint64_t type_hash, uint64_t version,
                              uint32_t payload_size, uint64_t reserved,
                              const std::string& body) {
  message::PodWireHeader hdr{};
  hdr.magic = message::kPodWireMagic;
  hdr.version = static_cast<uint32_t>(version);
  hdr.type_hash = type_hash;
  hdr.payload_size = payload_size;
  hdr.payload_offset = static_cast<uint16_t>(sizeof(message::PodWireHeader));
  hdr.flags = message::NativePodEndianFlag();
  hdr.reserved = reserved;
  std::string out(reinterpret_cast<const char*>(&hdr), sizeof(hdr));
  out.append(body);
  return out;
}

class MockRpcBackend : public transport::ITransportBackend {
 public:
  std::string Name() const override { return "mock_pod_mcap_rpc"; }
  bool Init(const std::string& = "") override { return true; }
  void Shutdown() override {
    std::lock_guard<std::mutex> lk(mtx_);
    services_.clear();
    subscribers_.clear();
  }
  bool Publish(const std::string& channel, const void* data, size_t size,
               const transport::MessageInfo& info) override {
    std::vector<transport::RawMessageCallback> cbs;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      auto it = subscribers_.find(channel);
      if (it != subscribers_.end()) cbs = it->second;
    }
    for (auto& cb : cbs) {
      if (cb) cb(data, size, info);
    }
    return true;
  }
  bool Subscribe(const std::string& channel,
                 transport::RawMessageCallback callback) override {
    std::lock_guard<std::mutex> lk(mtx_);
    if (channel == throw_subscribe_channel_) {
      ++throw_subscribe_attempts_;
      throw std::runtime_error("injected subscribe failure");
    }
    subscribers_[channel].push_back(std::move(callback));
    return true;
  }
  void Unsubscribe(const std::string& channel) override {
    std::lock_guard<std::mutex> lk(mtx_);
    subscribers_.erase(channel);
  }
  bool SupportsRpc() const override { return true; }
  bool RegisterService(const std::string& service_name,
                       transport::RpcRequestHandler handler) override {
    std::lock_guard<std::mutex> lk(mtx_);
    if (services_.count(service_name) != 0) return false;
    services_[service_name] = std::move(handler);
    return true;
  }
  void UnregisterService(const std::string& service_name) override {
    std::lock_guard<std::mutex> lk(mtx_);
    services_.erase(service_name);
  }
  bool CallService(const std::string& service_name, const void* req_data,
                   size_t req_size, uint64_t, std::string* out_resp) override {
    transport::RpcRequestHandler handler;
    bool found = false;
    bool fail = false;
    bool is_schema = false;
    bool throw_schema = false;
    uint64_t delay_ms = 0;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      is_schema =
          service_name.rfind(message::kPodSchemaServicePrefix, 0) == 0;
      if (is_schema) {
        ++schema_call_count_;
        if (throw_schema_calls_) throw_schema = true;
        if (fail_remaining_ > 0) {
          --fail_remaining_;
          fail = true;
        }
        delay_ms = schema_call_delay_ms_;
      }
      if (!fail && !throw_schema) {
        auto it = services_.find(service_name);
        if (it != services_.end()) {
          handler = it->second;
          found = true;
        }
      }
    }
    if (throw_schema) throw std::runtime_error("injected schema call failure");
    if (delay_ms > 0) {
      std::this_thread::sleep_for(std::chrono::milliseconds(delay_ms));
    }
    bool ok = false;
    if (!fail && found) ok = handler(req_data, req_size, out_resp);
    if (is_schema) {
      std::lock_guard<std::mutex> lk(mtx_);
      ++schema_completed_count_;
    }
    return ok;
  }
  uint64_t SchemaCallCount() const {
    std::lock_guard<std::mutex> lk(mtx_);
    return schema_call_count_;
  }
  uint64_t SchemaCompletedCount() const {
    std::lock_guard<std::mutex> lk(mtx_);
    return schema_completed_count_;
  }
  void SetSchemaFailFirst(uint64_t n) {
    std::lock_guard<std::mutex> lk(mtx_);
    fail_remaining_ = n;
  }
  void SetSchemaDelayMs(uint64_t ms) {
    std::lock_guard<std::mutex> lk(mtx_);
    schema_call_delay_ms_ = ms;
  }
  void SetThrowOnSchemaCalls(bool v) {
    std::lock_guard<std::mutex> lk(mtx_);
    throw_schema_calls_ = v;
  }
  void SetThrowOnSubscribe(const std::string& channel) {
    std::lock_guard<std::mutex> lk(mtx_);
    throw_subscribe_channel_ = channel;
  }
  uint64_t ThrowSubscribeAttempts() const {
    std::lock_guard<std::mutex> lk(mtx_);
    return throw_subscribe_attempts_;
  }

 private:
  mutable std::mutex mtx_;
  std::unordered_map<std::string, transport::RpcRequestHandler> services_;
  std::unordered_map<std::string, std::vector<transport::RawMessageCallback>>
      subscribers_;
  uint64_t schema_call_count_ = 0;
  uint64_t schema_completed_count_ = 0;
  uint64_t fail_remaining_ = 0;
  uint64_t schema_call_delay_ms_ = 0;
  bool throw_schema_calls_ = false;
  std::string throw_subscribe_channel_;
  uint64_t throw_subscribe_attempts_ = 0;
};

void ResetTransport() {
  auto* router = transport::HybridTransportRouter::Global();
  router->ClearRoutes();
  router->SetDefaultBackend("local");
  PodSchemaRegistry::Instance()->ClearForTest();
}

bool PublishLocal(const std::string& topic, const std::string& payload) {
  transport::MessageInfo info;
  return transport::HybridTransportRouter::Global()->Publish(
      topic, payload.data(), payload.size(), info);
}

void RunLocalDoubleLayoutCase(McapCompression codec, const std::string& tag) {
  ResetTransport();
  const auto schema_a = message::BuildPodSchemaDesc<pod_mcap_test::LayoutA>();
  const auto schema_b = message::BuildPodSchemaDesc<pod_mcap_test::LayoutB>();
  ASSERT_TRUE(PodSchemaRegistry::Instance()->Register(schema_a, false));
  ASSERT_TRUE(PodSchemaRegistry::Instance()->Register(schema_b, false));

  const std::string topic = "/pod_mcap/local_" + tag;
  const std::string topic_shared = "/pod_mcap/local_shared_" + tag;
  const std::string path = TempPath("local_" + tag);

  V11McapRecordOptions ropts;
  ropts.output_path = path;
  ropts.compression = codec;
  ropts.chunk_size_bytes = 128;
  ropts.white_channels = {topic, topic_shared};
  ropts.pinned_backend = "local";

  V11McapRecorder recorder;
  std::string err;
  ASSERT_TRUE(recorder.Start(ropts, nullptr, &err)) << err;

  pod_mcap_test::LayoutA a1{1, 1.5f};
  pod_mcap_test::LayoutB b1{2, 2.25, 7};
  pod_mcap_test::LayoutA a2{3, -3.5f};
  pod_mcap_test::LayoutB b2{4, 4.25, 9};
  pod_mcap_test::LayoutA a3{5, 5.5f};
  std::vector<std::string> expected = {
      MakePodWire(a1), MakePodWire(b1), MakePodWire(a2), MakePodWire(b2),
      MakePodWire(a3)};
  for (const auto& p : expected) ASSERT_FALSE(p.empty());
  ASSERT_TRUE(PublishLocal(topic, expected[0]));
  ASSERT_TRUE(PublishLocal(topic, expected[1]));
  ASSERT_TRUE(PublishLocal(topic, expected[2]));
  ASSERT_TRUE(PublishLocal(topic, expected[3]));
  ASSERT_TRUE(PublishLocal(topic_shared, expected[4]));
  ASSERT_TRUE(recorder.Stop(&err)) << err;
  EXPECT_EQ(recorder.recorded_messages(), expected.size());
  EXPECT_EQ(recorder.dropped_messages(), 0u);

  McapReader reader;
  ASSERT_TRUE(reader.OpenAndReadAll(path, &err)) << err;
  EXPECT_TRUE(reader.footer_crc_valid());
  EXPECT_TRUE(reader.data_crc_valid());
  EXPECT_EQ(reader.schemas().size(), 2u);
  EXPECT_EQ(reader.messages().size(), expected.size());

  std::map<uint64_t, uint16_t> sid_by_type;
  std::map<uint16_t, PodSchemaDesc> schema_by_id;
  for (const auto& kv : reader.schemas()) {
    EXPECT_EQ(kv.second.encoding, kPodMcapSchemaEncoding);
    PodSchemaDesc desc;
    ASSERT_TRUE(message::DeserializePodSchemaJson(kv.second.data, &desc));
    sid_by_type[desc.type_hash] = kv.first;
    schema_by_id[kv.first] = desc;
  }
  ASSERT_TRUE(sid_by_type.count(schema_a.type_hash));
  ASSERT_TRUE(sid_by_type.count(schema_b.type_hash));
  EXPECT_NE(sid_by_type[schema_a.type_hash], sid_by_type[schema_b.type_hash]);
  EXPECT_EQ(schema_by_id[sid_by_type[schema_a.type_hash]].layout_hash,
            schema_a.layout_hash);
  EXPECT_EQ(schema_by_id[sid_by_type[schema_b.type_hash]].layout_hash,
            schema_b.layout_hash);

  uint16_t a_channel = 0;
  uint16_t b_channel = 0;
  uint16_t shared_channel = 0;
  for (const auto& kv : reader.channels()) {
    const auto& ch = kv.second;
    EXPECT_EQ(ch.message_encoding, kPodMcapMessageEncoding);
    ASSERT_NE(ch.schema_id, 0u);
    auto sit = schema_by_id.find(ch.schema_id);
    ASSERT_NE(sit, schema_by_id.end());
    if (ch.topic == topic) {
      if (sit->second.type_hash == schema_a.type_hash) {
        a_channel = ch.id;
      } else if (sit->second.type_hash == schema_b.type_hash) {
        b_channel = ch.id;
      }
    } else if (ch.topic == topic_shared) {
      if (sit->second.type_hash == schema_a.type_hash) shared_channel = ch.id;
    }
  }
  ASSERT_NE(a_channel, 0u);
  ASSERT_NE(b_channel, 0u);
  ASSERT_NE(shared_channel, 0u);
  EXPECT_NE(a_channel, b_channel);
  EXPECT_EQ(reader.channels().at(shared_channel).schema_id,
            reader.channels().at(a_channel).schema_id);

  const uint16_t expected_channels[5] = {a_channel, b_channel, a_channel,
                                         b_channel, shared_channel};
  std::map<uint16_t, uint32_t> last_seq;
  for (std::size_t i = 0; i < expected.size(); ++i) {
    const auto& msg = reader.messages()[i];
    EXPECT_EQ(msg.channel_id, expected_channels[i]);
    EXPECT_EQ(msg.data, expected[i]);
    const auto& schema = schema_by_id.at(reader.channels().at(msg.channel_id).schema_id);
    PodMcapIdentity ident;
    ASSERT_TRUE(ParsePodMcapIdentity(msg.data.data(), msg.data.size(), &ident));
    EXPECT_EQ(ident.type_hash, schema.type_hash);
    EXPECT_EQ(ident.layout_hash, schema.layout_hash);
    EXPECT_EQ(ident.version, schema.version);
    EXPECT_EQ(ident.payload_size, schema.size);
    EXPECT_EQ(msg.sequence, ++last_seq[msg.channel_id]);
  }
  std::error_code ec;
  std::filesystem::remove(path, ec);
}

TEST(PodMcapRecorderTest, LocalDoubleLayoutAllCompressions) {
  ScopedEnvVar no_local_cache("CYBER_POD_SCHEMA_DIR", "");
  RunLocalDoubleLayoutCase(McapCompression::kNone, "none");
  RunLocalDoubleLayoutCase(McapCompression::kZstd, "zstd");
  RunLocalDoubleLayoutCase(McapCompression::kLz4, "lz4");
  PodSchemaRegistry::Instance()->ClearForTest();
}

TEST(PodMcapRecorderTest, MissingSchemaOpaqueConflictAndFallbacks) {
  ScopedEnvVar no_local_cache("CYBER_POD_SCHEMA_DIR", "");
  ResetTransport();
  const auto conflict_schema =
      message::BuildPodSchemaDesc<pod_mcap_test::ConflictPod>();
  ASSERT_TRUE(
      PodSchemaRegistry::Instance()->Register(conflict_schema, false));

  const std::string topic_missing = "/pod_mcap/missing";
  const std::string topic_opaque = "/pod_mcap/opaque";
  const std::string topic_conflict = "/pod_mcap/conflict";
  const std::string topic_raw = "/pod_mcap/raw";
  const std::string topic_proto = "/pod_mcap/proto";
  const std::string path = TempPath("fallback");

  V11McapRecordOptions ropts;
  ropts.output_path = path;
  ropts.compression = McapCompression::kZstd;
  ropts.white_channels = {topic_missing, topic_opaque, topic_conflict,
                          topic_raw, topic_proto};
  ropts.pinned_backend = "local";
  ropts.channel_message_types = {
      {topic_proto, "apollo.cyber.proto.Chatter"}};

  V11McapRecorder recorder;
  std::string err;
  ASSERT_TRUE(recorder.Start(ropts, nullptr, &err)) << err;

  const uint64_t missing_type = 0x1111222233334444ULL;
  const uint64_t missing_layout = 0x5555666677778888ULL;
  const std::string missing_wire =
      MakeManualPodWire(missing_type, 3, 8, missing_layout,
                        std::string("MISSING!"));
  const std::string opaque_wire =
      MakeManualPodWire(conflict_schema.type_hash, conflict_schema.version,
                        conflict_schema.size, message::kPodOpaqueLayoutHash,
                        std::string(conflict_schema.size, '\x5a'));
  const uint64_t wrong_layout = conflict_schema.layout_hash ^ 0xABCDEF0123456789ULL;
  const std::string conflict_wire =
      MakeManualPodWire(conflict_schema.type_hash, conflict_schema.version,
                        conflict_schema.size, wrong_layout,
                        std::string(conflict_schema.size, '\x33'));
  const std::string raw_wire = "plain raw bytes, not pod1";
  apollo::cyber::proto::Chatter chatter;
  chatter.set_seq(7);
  chatter.set_content("proto-content");
  std::string proto_wire;
  ASSERT_TRUE(chatter.SerializeToString(&proto_wire));

  ASSERT_TRUE(PublishLocal(topic_missing, missing_wire));
  ASSERT_TRUE(PublishLocal(topic_opaque, opaque_wire));
  ASSERT_TRUE(PublishLocal(topic_conflict, conflict_wire));
  ASSERT_TRUE(PublishLocal(topic_raw, raw_wire));
  ASSERT_TRUE(PublishLocal(topic_proto, proto_wire));
  ASSERT_TRUE(recorder.Stop(&err)) << err;
  EXPECT_EQ(recorder.recorded_messages(), 5u);
  EXPECT_EQ(recorder.dropped_messages(), 0u);

  McapReader reader;
  ASSERT_TRUE(reader.OpenAndReadAll(path, &err)) << err;
  ASSERT_EQ(reader.messages().size(), 5u);
  const std::vector<std::string> expected_payloads = {
      missing_wire, opaque_wire, conflict_wire, raw_wire, proto_wire};
  for (std::size_t i = 0; i < expected_payloads.size(); ++i) {
    EXPECT_EQ(reader.messages()[i].data, expected_payloads[i]);
  }
  ASSERT_EQ(reader.schemas().size(), 1u);
  EXPECT_EQ(reader.schemas().begin()->second.encoding, "protobuf");

  bool saw_missing = false, saw_opaque = false, saw_conflict = false;
  bool saw_raw = false, saw_proto = false;
  for (const auto& kv : reader.channels()) {
    const auto& ch = kv.second;
    if (ch.topic == topic_missing) {
      saw_missing = true;
      EXPECT_EQ(ch.schema_id, 0u);
      EXPECT_EQ(ch.message_encoding, kPodMcapMessageEncoding);
      EXPECT_EQ(ch.metadata.at("pod_type_hash"),
                message::FormatPodHexU64(missing_type));
      EXPECT_EQ(ch.metadata.at("pod_layout_hash"),
                message::FormatPodHexU64(missing_layout));
    } else if (ch.topic == topic_opaque) {
      saw_opaque = true;
      EXPECT_EQ(ch.schema_id, 0u);
      EXPECT_EQ(ch.message_encoding, kPodMcapMessageEncoding);
      EXPECT_EQ(ch.metadata.at("pod_opaque"), "true");
    } else if (ch.topic == topic_conflict) {
      saw_conflict = true;
      EXPECT_EQ(ch.schema_id, 0u);
      EXPECT_EQ(ch.message_encoding, kPodMcapMessageEncoding);
      EXPECT_EQ(ch.metadata.at("pod_layout_hash"),
                message::FormatPodHexU64(wrong_layout));
    } else if (ch.topic == topic_raw) {
      saw_raw = true;
      EXPECT_EQ(ch.schema_id, 0u);
      EXPECT_EQ(ch.message_encoding, "raw");
    } else if (ch.topic == topic_proto) {
      saw_proto = true;
      EXPECT_NE(ch.schema_id, 0u);
      EXPECT_EQ(ch.message_encoding, "protobuf");
      EXPECT_EQ(ch.metadata.at("message_type"),
                "apollo.cyber.proto.Chatter");
    }
  }
  EXPECT_TRUE(saw_missing);
  EXPECT_TRUE(saw_opaque);
  EXPECT_TRUE(saw_conflict);
  EXPECT_TRUE(saw_raw);
  EXPECT_TRUE(saw_proto);
  std::error_code ec;
  std::filesystem::remove(path, ec);
  PodSchemaRegistry::Instance()->ClearForTest();
}

TEST(PodMcapRecorderTest, RemoteColdQuerySlowDoesNotBlockAndRestartWorks) {
  ScopedEnvVar no_local_cache("CYBER_POD_SCHEMA_DIR", "");
  ResetTransport();
  auto mock = std::make_shared<MockRpcBackend>();
  const auto schema = message::BuildPodSchemaDesc<pod_mcap_test::RemotePod>();
  std::string schema_json;
  ASSERT_TRUE(message::SerializePodSchemaJson(schema, &schema_json));
  const std::string exact_service =
      PodSchemaRegistry::ServiceNameForTypeAndLayoutHash(
          schema.type_hash, schema.layout_hash);
  auto handler = [schema_json](const void*, size_t, std::string* out) {
    *out = schema_json;
    return true;
  };
  ASSERT_TRUE(mock->RegisterService(exact_service, handler));

  const std::string topic = "/pod_mcap/remote";
  V11McapRecordOptions ropts;
  ropts.output_path = TempPath("remote_run1");
  ropts.compression = McapCompression::kZstd;
  ropts.chunk_size_bytes = 256;
  ropts.white_channels = {topic};
  ropts.pinned_backend = "local";
  const std::string path1 = ropts.output_path;

  V11McapRecorder recorder;
  std::string err;
  ASSERT_TRUE(recorder.Start(ropts, mock, &err)) << err;

  mock->SetSchemaDelayMs(150);
  pod_mcap_test::RemotePod m1{100, 1, 1.25f};
  pod_mcap_test::RemotePod m2{200, 2, 2.5f};
  const std::string wire1 = MakePodWire(m1);
  const std::string wire2 = MakePodWire(m2);
  ASSERT_FALSE(wire1.empty());
  ASSERT_FALSE(wire2.empty());
  ASSERT_TRUE(PublishLocal(topic, wire1));
  // Slow remote query must not delay persisting the first frame.
  ASSERT_TRUE(WaitFor([&]() { return recorder.recorded_messages() >= 1u; },
                      80));
  EXPECT_EQ(mock->SchemaCompletedCount(), 0u);
  ASSERT_TRUE(WaitFor([&]() { return mock->SchemaCallCount() >= 1u; }, 500));
  std::this_thread::sleep_for(std::chrono::milliseconds(220));
  ASSERT_TRUE(PublishLocal(topic, wire2));
  ASSERT_TRUE(recorder.Stop(&err)) << err;
  EXPECT_EQ(recorder.recorded_messages(), 2u);
  EXPECT_EQ(recorder.dropped_messages(), 0u);

  {
    McapReader reader;
    ASSERT_TRUE(reader.OpenAndReadAll(path1, &err)) << err;
    EXPECT_EQ(reader.schemas().size(), 1u);
    ASSERT_EQ(reader.messages().size(), 2u);
    EXPECT_EQ(reader.messages()[0].data, wire1);
    EXPECT_EQ(reader.messages()[1].data, wire2);
    const uint16_t sid = reader.schemas().begin()->first;
    EXPECT_EQ(reader.schemas().begin()->second.encoding,
              kPodMcapSchemaEncoding);
    PodSchemaDesc desc;
    ASSERT_TRUE(
        message::DeserializePodSchemaJson(reader.schemas().begin()->second.data,
                                          &desc));
    EXPECT_EQ(desc.type_hash, schema.type_hash);
    EXPECT_EQ(desc.layout_hash, schema.layout_hash);

    bool linked_second = false;
    for (const auto& kv : reader.channels()) {
      const auto& ch = kv.second;
      EXPECT_EQ(ch.topic, topic);
      EXPECT_EQ(ch.message_encoding, kPodMcapMessageEncoding);
      EXPECT_TRUE(ch.schema_id == 0u || ch.schema_id == sid);
      if (ch.schema_id == sid) {
        for (const auto& msg : reader.messages()) {
          if (msg.channel_id == ch.id && msg.data == wire2) {
            linked_second = true;
          }
        }
      }
    }
    EXPECT_TRUE(linked_second);
    std::error_code ec;
    std::filesystem::remove(path1, ec);
  }

  // Restart: fresh recorder state + cold registry; remote returns after
  // two transient failures, exercising bounded retry and late summary schema.
  PodSchemaRegistry::Instance()->ClearForTest();
  mock->UnregisterService(exact_service);
  ASSERT_TRUE(mock->RegisterService(exact_service, handler));
  mock->SetSchemaDelayMs(0);
  const uint64_t before_restart_calls = mock->SchemaCallCount();
  mock->SetSchemaFailFirst(2);
  ropts.output_path = TempPath("remote_run2");
  const std::string path2 = ropts.output_path;
  ASSERT_TRUE(recorder.Start(ropts, mock, &err)) << err;
  pod_mcap_test::RemotePod m3{300, 3, 3.75f};
  const std::string wire3 = MakePodWire(m3);
  ASSERT_TRUE(PublishLocal(topic, wire3));
  ASSERT_TRUE(WaitFor(
      [&]() {
        return mock->SchemaCallCount() >= before_restart_calls + 3u;
      },
      500));
  std::this_thread::sleep_for(std::chrono::milliseconds(60));
  ASSERT_TRUE(recorder.Stop(&err)) << err;
  EXPECT_EQ(recorder.recorded_messages(), 1u);
  {
    McapReader reader;
    ASSERT_TRUE(reader.OpenAndReadAll(path2, &err)) << err;
    EXPECT_EQ(reader.messages().size(), 1u);
    EXPECT_EQ(reader.messages()[0].data, wire3);
    EXPECT_EQ(reader.schemas().size(), 1u);
    const auto& mcap_schema = reader.schemas().begin()->second;
    EXPECT_EQ(mcap_schema.encoding, kPodMcapSchemaEncoding);
    PodSchemaDesc desc;
    ASSERT_TRUE(message::DeserializePodSchemaJson(mcap_schema.data, &desc));
    EXPECT_EQ(desc.type_hash, schema.type_hash);
    bool resolved = false;
    for (const auto& kv : reader.channels()) {
      const auto& ch = kv.second;
      EXPECT_EQ(ch.topic, topic);
      EXPECT_EQ(ch.message_encoding, kPodMcapMessageEncoding);
      if (ch.schema_id == 0u) {
        PodMcapIdentity ident;
        ASSERT_TRUE(ParsePodMcapIdentity(wire3.data(), wire3.size(), &ident));
        EXPECT_EQ(ch.metadata.at("pod_type_hash"),
                  message::FormatPodHexU64(ident.type_hash));
        EXPECT_EQ(ch.metadata.at("pod_layout_hash"),
                  message::FormatPodHexU64(ident.layout_hash));
        if (ident.type_hash == desc.type_hash &&
            ident.layout_hash == desc.layout_hash &&
            ident.version == desc.version &&
            ident.payload_size == desc.size) {
          resolved = true;
        }
      } else if (ch.schema_id == reader.schemas().begin()->first) {
        resolved = true;
      }
    }
    EXPECT_TRUE(resolved);
    std::error_code ec;
    std::filesystem::remove(path2, ec);
  }
  PodSchemaRegistry::Instance()->ClearForTest();
}

TEST(PodMcapRecorderTest, RemoteMissingSchemaQueriesAreBoundedAndDeduped) {
  ScopedEnvVar no_local_cache("CYBER_POD_SCHEMA_DIR", "");
  ResetTransport();
  auto mock = std::make_shared<MockRpcBackend>();
  const std::string topic = "/pod_mcap/remote_missing";
  const std::string path = TempPath("remote_missing");
  V11McapRecordOptions ropts;
  ropts.output_path = path;
  ropts.white_channels = {topic};
  ropts.pinned_backend = "local";

  V11McapRecorder recorder;
  std::string err;
  ASSERT_TRUE(recorder.Start(ropts, mock, &err)) << err;
  const uint64_t before = mock->SchemaCallCount();
  std::vector<std::string> expected;
  for (int i = 0; i < 8; ++i) {
    expected.push_back(MakeManualPodWire(0xDEAD111122223333ULL, 1, 4,
                                         0xCAFE444455556666ULL,
                                         std::string(4, static_cast<char>(i))));
    ASSERT_TRUE(PublishLocal(topic, expected.back()));
    std::this_thread::sleep_for(std::chrono::milliseconds(2));
  }
  ASSERT_TRUE(WaitFor([&]() { return mock->SchemaCallCount() > before; }, 500));
  std::this_thread::sleep_for(std::chrono::milliseconds(150));
  ASSERT_TRUE(recorder.Stop(&err)) << err;
  const uint64_t calls = mock->SchemaCallCount() - before;
  EXPECT_GE(calls, 1u);
  EXPECT_LE(calls, 4u);
  EXPECT_EQ(recorder.recorded_messages(), expected.size());
  McapReader reader;
  ASSERT_TRUE(reader.OpenAndReadAll(path, &err)) << err;
  EXPECT_TRUE(reader.schemas().empty());
  ASSERT_EQ(reader.messages().size(), expected.size());
  for (std::size_t i = 0; i < expected.size(); ++i) {
    EXPECT_EQ(reader.messages()[i].data, expected[i]);
  }
  ASSERT_EQ(reader.channels().size(), 1u);
  EXPECT_EQ(reader.channels().begin()->second.schema_id, 0u);
  EXPECT_EQ(reader.channels().begin()->second.message_encoding,
            kPodMcapMessageEncoding);
  std::error_code ec;
  std::filesystem::remove(path, ec);
  PodSchemaRegistry::Instance()->ClearForTest();
}

TEST(PodMcapRecorderTest, RejectsEmptyFieldsForgedLayoutSchema) {
  ScopedEnvVar no_local_cache("CYBER_POD_SCHEMA_DIR", "");
  ResetTransport();
  auto mock = std::make_shared<MockRpcBackend>();
  PodSchemaDesc forged;
  forged.name = "ForgedEmpty";
  forged.version = 1;
  forged.type_hash = 0x1234567890ABCDEFULL;
  forged.layout_hash = 0xFEDCBA0987654321ULL;
  forged.size = 8;
  forged.align = 4;
  const std::string forged_json =
      "{\"schema_format\":1,\"name\":\"ForgedEmpty\",\"version\":1,"
      "\"type_hash\":\"" + message::FormatPodHexU64(forged.type_hash) + "\","
      "\"layout_hash\":\"" + message::FormatPodHexU64(forged.layout_hash) + "\","
      "\"size\":8,\"align\":4,\"endian\":\"little\",\"fields\":[]}";
  ASSERT_TRUE(mock->RegisterService(
      PodSchemaRegistry::ServiceNameForTypeAndLayoutHash(
          forged.type_hash, forged.layout_hash),
      [forged_json](const void*, size_t, std::string* out) {
        if (out != nullptr) *out = forged_json;
        return true;
      }));

  const std::string topic = "/pod_mcap/forged_empty";
  const std::string path = TempPath("forged_empty");
  const std::string wire =
      MakeManualPodWire(forged.type_hash, forged.version, forged.size,
                        forged.layout_hash, std::string("FORGED!!"));

  V11McapRecordOptions ropts;
  ropts.output_path = path;
  ropts.white_channels = {topic};
  ropts.pinned_backend = "local";

  V11McapRecorder recorder;
  std::string err;
  ASSERT_TRUE(recorder.Start(ropts, mock, &err)) << err;
  const uint64_t before = mock->SchemaCallCount();
  ASSERT_TRUE(PublishLocal(topic, wire));
  ASSERT_TRUE(WaitFor([&]() { return mock->SchemaCallCount() > before; }, 1000));
  ASSERT_TRUE(recorder.Stop(&err)) << err;
  EXPECT_EQ(recorder.recorded_messages(), 1u);
  EXPECT_EQ(recorder.dropped_messages(), 0u);
  EXPECT_TRUE(PodSchemaRegistry::Instance()->ListAll().empty());

  McapReader reader;
  ASSERT_TRUE(reader.OpenAndReadAll(path, &err)) << err;
  EXPECT_TRUE(reader.schemas().empty());
  ASSERT_EQ(reader.messages().size(), 1u);
  EXPECT_EQ(reader.messages()[0].data, wire);
  ASSERT_EQ(reader.channels().size(), 1u);
  EXPECT_EQ(reader.channels().begin()->second.schema_id, 0u);
  EXPECT_EQ(reader.channels().begin()->second.message_encoding,
            kPodMcapMessageEncoding);
  std::error_code ec;
  std::filesystem::remove(path, ec);
  PodSchemaRegistry::Instance()->ClearForTest();
}

TEST(PodMcapRecorderTest, ImmediateStopLastFrameRecoversSchemaFromSummary) {
  ScopedEnvVar no_local_cache("CYBER_POD_SCHEMA_DIR", "");
  ResetTransport();
  auto mock = std::make_shared<MockRpcBackend>();
  const auto schema = message::BuildPodSchemaDesc<pod_mcap_test::RemotePod>();
  std::string schema_json;
  ASSERT_TRUE(message::SerializePodSchemaJson(schema, &schema_json));
  const std::string exact_service =
      PodSchemaRegistry::ServiceNameForTypeAndLayoutHash(
          schema.type_hash, schema.layout_hash);
  auto handler = [schema_json](const void*, size_t, std::string* out) {
    *out = schema_json;
    return true;
  };
  ASSERT_TRUE(mock->RegisterService(exact_service, handler));

  const std::string topic = "/pod_mcap/stop_immediate";
  const std::string path = TempPath("stop_immediate");
  V11McapRecordOptions ropts;
  ropts.output_path = path;
  ropts.white_channels = {topic};
  ropts.pinned_backend = "local";

  V11McapRecorder recorder;
  std::string err;
  ASSERT_TRUE(recorder.Start(ropts, mock, &err)) << err;
  const uint64_t before = mock->SchemaCallCount();
  const std::string wire = MakePodWire(pod_mcap_test::RemotePod{42, 7, 1.5f});
  ASSERT_FALSE(wire.empty());
  ASSERT_TRUE(PublishLocal(topic, wire));
  ASSERT_TRUE(recorder.Stop(&err)) << err;
  EXPECT_EQ(recorder.recorded_messages(), 1u);
  EXPECT_EQ(recorder.dropped_messages(), 0u);
  EXPECT_EQ(mock->SchemaCallCount(), before + 1u);

  McapStreamReader stream;
  ASSERT_TRUE(stream.Open(path, McapReadOptions{}, &err)) << err;
  ASSERT_EQ(stream.schemas().size(), 1u);
  const uint16_t sid = stream.schemas().begin()->first;
  const auto& summary_schema = stream.schemas().begin()->second;
  EXPECT_EQ(summary_schema.encoding, kPodMcapSchemaEncoding);
  PodSchemaDesc desc;
  ASSERT_TRUE(message::DeserializePodSchemaJson(summary_schema.data, &desc));
  EXPECT_EQ(desc.type_hash, schema.type_hash);
  EXPECT_EQ(desc.layout_hash, schema.layout_hash);
  EXPECT_EQ(desc.version, schema.version);
  EXPECT_EQ(desc.size, schema.size);
  ASSERT_EQ(stream.channels().size(), 1u);
  const auto& ch = stream.channels().begin()->second;
  EXPECT_EQ(ch.topic, topic);
  EXPECT_EQ(ch.message_encoding, kPodMcapMessageEncoding);
  EXPECT_TRUE(ch.schema_id == 0u || ch.schema_id == sid);
  EXPECT_EQ(ch.metadata.at("pod_type_hash"),
            message::FormatPodHexU64(schema.type_hash));
  EXPECT_EQ(ch.metadata.at("pod_layout_hash"),
            message::FormatPodHexU64(schema.layout_hash));

  McapMessage msg;
  std::string msg_topic;
  ASSERT_TRUE(stream.ReadNextMessage(&msg, &msg_topic, &err)) << err;
  EXPECT_EQ(msg_topic, topic);
  EXPECT_EQ(msg.data, wire);
  EXPECT_FALSE(stream.ReadNextMessage(&msg, &msg_topic, &err));
  std::error_code ec;
  std::filesystem::remove(path, ec);
  PodSchemaRegistry::Instance()->ClearForTest();
}

TEST(PodMcapRecorderTest, LegacyWireAmbiguousLayoutsNotBound) {
  ScopedEnvVar no_local_cache("CYBER_POD_SCHEMA_DIR", "");
  ResetTransport();
  auto schema_a =
      message::BuildPodSchemaDesc<pod_mcap_test::AmbiguousLayoutA>();
  auto schema_b =
      message::BuildPodSchemaDesc<pod_mcap_test::AmbiguousLayoutB>();
  const uint64_t shared_type_hash = 0x0A0B0C0D0E0F1011ULL;
  schema_a.type_hash = shared_type_hash;
  schema_b.type_hash = shared_type_hash;
  schema_a.name = "AmbiguousLegacyPod";
  schema_b.name = "AmbiguousLegacyPod";
  schema_a.layout_hash = message::ComputePodSchemaLayoutHash(schema_a);
  schema_b.layout_hash = message::ComputePodSchemaLayoutHash(schema_b);
  ASSERT_NE(schema_a.layout_hash, schema_b.layout_hash);
  ASSERT_EQ(schema_a.version, schema_b.version);
  ASSERT_EQ(schema_a.size, schema_b.size);
  ASSERT_TRUE(PodSchemaRegistry::Instance()->Register(schema_a, false));
  ASSERT_TRUE(PodSchemaRegistry::Instance()->Register(schema_b, false));

  auto mock = std::make_shared<MockRpcBackend>();
  std::string schema_json;
  ASSERT_TRUE(message::SerializePodSchemaJson(schema_a, &schema_json));
  ASSERT_TRUE(mock->RegisterService(
      PodSchemaRegistry::ServiceNameForTypeHash(shared_type_hash),
      [schema_json](const void*, size_t, std::string* out) {
        *out = schema_json;
        return true;
      }));

  const std::string topic = "/pod_mcap/legacy_ambiguous";
  const std::string path = TempPath("legacy_ambiguous");
  V11McapRecordOptions ropts;
  ropts.output_path = path;
  ropts.white_channels = {topic};
  ropts.pinned_backend = "local";

  V11McapRecorder recorder;
  std::string err;
  ASSERT_TRUE(recorder.Start(ropts, mock, &err)) << err;
  const uint64_t before = mock->SchemaCallCount();
  const std::string wire =
      MakeManualPodWire(shared_type_hash, 1, schema_a.size, 0,
                        std::string(schema_a.size, '\x11'));
  ASSERT_TRUE(PublishLocal(topic, wire));
  ASSERT_TRUE(recorder.Stop(&err)) << err;
  EXPECT_EQ(recorder.recorded_messages(), 1u);
  EXPECT_EQ(recorder.dropped_messages(), 0u);
  EXPECT_EQ(mock->SchemaCallCount(), before);

  McapReader reader;
  ASSERT_TRUE(reader.OpenAndReadAll(path, &err)) << err;
  EXPECT_TRUE(reader.schemas().empty());
  ASSERT_EQ(reader.messages().size(), 1u);
  EXPECT_EQ(reader.messages()[0].data, wire);
  ASSERT_EQ(reader.channels().size(), 1u);
  const auto& ch = reader.channels().begin()->second;
  EXPECT_EQ(ch.schema_id, 0u);
  EXPECT_EQ(ch.message_encoding, kPodMcapMessageEncoding);
  EXPECT_EQ(ch.metadata.at("pod_layout_hash"),
            message::FormatPodHexU64(0));
  std::error_code ec;
  std::filesystem::remove(path, ec);
  PodSchemaRegistry::Instance()->ClearForTest();
}

TEST(PodMcapRecorderTest, FailedRemoteLookupRetriesRateLimitedAndRecovers) {
  ScopedEnvVar no_local_cache("CYBER_POD_SCHEMA_DIR", "");
  ResetTransport();
  auto mock = std::make_shared<MockRpcBackend>();
  const auto schema =
      message::BuildPodSchemaDesc<pod_mcap_test::RemotePod>();
  std::string schema_json;
  ASSERT_TRUE(message::SerializePodSchemaJson(schema, &schema_json));
  const std::string exact_service =
      PodSchemaRegistry::ServiceNameForTypeAndLayoutHash(
          schema.type_hash, schema.layout_hash);
  auto handler = [schema_json](const void*, size_t, std::string* out) {
    *out = schema_json;
    return true;
  };
  ASSERT_TRUE(mock->RegisterService(exact_service, handler));
  mock->SetSchemaFailFirst(4);

  const std::string topic = "/pod_mcap/remote_retry";
  const std::string path = TempPath("remote_retry");
  V11McapRecordOptions ropts;
  ropts.output_path = path;
  ropts.white_channels = {topic};
  ropts.pinned_backend = "local";

  V11McapRecorder recorder;
  std::string err;
  ASSERT_TRUE(recorder.Start(ropts, mock, &err)) << err;
  const uint64_t before = mock->SchemaCallCount();
  const std::string wire1 = MakePodWire(pod_mcap_test::RemotePod{1, 1, 1.0f});
  const std::string wire2 = MakePodWire(pod_mcap_test::RemotePod{2, 2, 2.0f});
  const std::string wire3 = MakePodWire(pod_mcap_test::RemotePod{3, 3, 3.0f});
  const std::string wire4 = MakePodWire(pod_mcap_test::RemotePod{4, 4, 4.0f});
  ASSERT_FALSE(wire1.empty());
  ASSERT_FALSE(wire2.empty());
  ASSERT_FALSE(wire3.empty());
  ASSERT_FALSE(wire4.empty());

  ASSERT_TRUE(PublishLocal(topic, wire1));
  ASSERT_TRUE(WaitFor(
      [&]() { return mock->SchemaCallCount() >= before + 4u; }, 1000));
  std::this_thread::sleep_for(std::chrono::milliseconds(60));
  const uint64_t failed_calls = mock->SchemaCallCount() - before;
  ASSERT_TRUE(PublishLocal(topic, wire2));
  std::this_thread::sleep_for(std::chrono::milliseconds(150));
  EXPECT_EQ(mock->SchemaCallCount() - before, failed_calls);

  std::this_thread::sleep_for(std::chrono::milliseconds(1900));
  ASSERT_TRUE(PublishLocal(topic, wire3));
  ASSERT_TRUE(WaitFor(
      [&]() { return mock->SchemaCallCount() >= before + failed_calls + 1u; },
      1000));
  std::this_thread::sleep_for(std::chrono::milliseconds(150));
  ASSERT_TRUE(PublishLocal(topic, wire4));
  ASSERT_TRUE(WaitFor([&]() { return recorder.recorded_messages() >= 4u; }, 1000));
  ASSERT_TRUE(recorder.Stop(&err)) << err;
  EXPECT_EQ(recorder.recorded_messages(), 4u);
  EXPECT_EQ(recorder.dropped_messages(), 0u);

  McapReader reader;
  ASSERT_TRUE(reader.OpenAndReadAll(path, &err)) << err;
  ASSERT_EQ(reader.schemas().size(), 1u);
  const uint16_t sid = reader.schemas().begin()->first;
  EXPECT_EQ(reader.schemas().begin()->second.encoding, kPodMcapSchemaEncoding);
  PodSchemaDesc desc;
  ASSERT_TRUE(
      message::DeserializePodSchemaJson(reader.schemas().begin()->second.data,
                                        &desc));
  EXPECT_EQ(desc.type_hash, schema.type_hash);
  EXPECT_EQ(desc.layout_hash, schema.layout_hash);
  ASSERT_EQ(reader.messages().size(), 4u);
  bool linked_late_frame = false;
  for (const auto& kv : reader.channels()) {
    const auto& ch = kv.second;
    EXPECT_EQ(ch.message_encoding, kPodMcapMessageEncoding);
    if (ch.schema_id != sid) continue;
    for (const auto& msg : reader.messages()) {
      if (msg.channel_id == ch.id && msg.data == wire4) {
        linked_late_frame = true;
      }
    }
  }
  EXPECT_TRUE(linked_late_frame);
  std::error_code ec;
  std::filesystem::remove(path, ec);
  PodSchemaRegistry::Instance()->ClearForTest();
}

TEST(PodMcapRecorderTest, RejectsOfflineInvalidFieldSchemasButKeepsPodFrames) {
  ScopedEnvVar no_local_cache("CYBER_POD_SCHEMA_DIR", "");
  ResetTransport();
  PodSchemaDesc empty_zero;
  empty_zero.name = "ForgedEmptyZero";
  empty_zero.version = 1;
  empty_zero.type_hash = 0x1111222233334445ULL;
  empty_zero.layout_hash = 0;
  empty_zero.size = 8;
  empty_zero.align = 4;
  ASSERT_TRUE(PodSchemaRegistry::Instance()->Register(empty_zero, false));

  PodSchemaDesc bad_align =
      message::BuildPodSchemaDesc<pod_mcap_test::LayoutA>();
  bad_align.type_hash = 0x1111222233334446ULL;
  bad_align.align = 3;
  bad_align.layout_hash = message::ComputePodSchemaLayoutHash(bad_align);
  auto mock = std::make_shared<MockRpcBackend>();
  const std::string bad_align_json =
      "{\"schema_format\":1,\"name\":\"LayoutA\",\"version\":1,"
      "\"type_hash\":\"" + message::FormatPodHexU64(bad_align.type_hash) + "\","
      "\"layout_hash\":\"" + message::FormatPodHexU64(bad_align.layout_hash) +
      "\",\"size\":8,\"align\":3,\"endian\":\"little\",\"fields\":["
      "{\"name\":\"seq\",\"type\":\"uint32\",\"offset\":0,\"size\":4,"
      "\"elem_size\":4,\"align\":4},"
      "{\"name\":\"value\",\"type\":\"float32\",\"offset\":4,\"size\":4,"
      "\"elem_size\":4,\"align\":4}]}";
  ASSERT_TRUE(mock->RegisterService(
      PodSchemaRegistry::ServiceNameForTypeAndLayoutHash(
          bad_align.type_hash, bad_align.layout_hash),
      [bad_align_json](const void*, size_t, std::string* out) {
        if (out != nullptr) *out = bad_align_json;
        return true;
      }));

  const std::string topic_empty = "/pod_mcap/invalid_empty";
  const std::string topic_align = "/pod_mcap/invalid_align";
  const std::string path = TempPath("invalid_fields");
  const std::string wire_empty =
      MakeManualPodWire(empty_zero.type_hash, empty_zero.version,
                        empty_zero.size, 0, std::string("EMPTY000"));
  pod_mcap_test::LayoutA raw{7, 1.5f};
  const std::string wire_align = MakeManualPodWire(
      bad_align.type_hash, bad_align.version, bad_align.size,
      bad_align.layout_hash,
      std::string(reinterpret_cast<const char*>(&raw), sizeof(raw)));

  V11McapRecordOptions ropts;
  ropts.output_path = path;
  ropts.white_channels = {topic_empty, topic_align};
  ropts.pinned_backend = "local";

  V11McapRecorder recorder;
  std::string err;
  ASSERT_TRUE(recorder.Start(ropts, mock, &err)) << err;
  const uint64_t before = mock->SchemaCallCount();
  ASSERT_TRUE(PublishLocal(topic_empty, wire_empty));
  ASSERT_TRUE(PublishLocal(topic_align, wire_align));
  ASSERT_TRUE(WaitFor([&]() { return mock->SchemaCallCount() > before; }, 1000));
  std::this_thread::sleep_for(std::chrono::milliseconds(50));
  ASSERT_TRUE(recorder.Stop(&err)) << err;
  EXPECT_EQ(recorder.recorded_messages(), 2u);
  EXPECT_EQ(recorder.dropped_messages(), 0u);
  EXPECT_NE(PodSchemaRegistry::Instance()
                ->LookupInMemory(bad_align.type_hash, bad_align.layout_hash,
                                 bad_align.version, bad_align.size)
                .status,
            PodSchemaLookupStatus::kFound);

  McapReader reader;
  ASSERT_TRUE(reader.OpenAndReadAll(path, &err)) << err;
  EXPECT_TRUE(reader.schemas().empty());
  ASSERT_EQ(reader.messages().size(), 2u);
  EXPECT_EQ(reader.messages()[0].data, wire_empty);
  EXPECT_EQ(reader.messages()[1].data, wire_align);
  ASSERT_EQ(reader.channels().size(), 2u);
  for (const auto& kv : reader.channels()) {
    EXPECT_EQ(kv.second.schema_id, 0u);
    EXPECT_EQ(kv.second.message_encoding, kPodMcapMessageEncoding);
  }
  std::error_code ec;
  std::filesystem::remove(path, ec);
  PodSchemaRegistry::Instance()->ClearForTest();
}

TEST(PodMcapRecorderTest, WriterFailureClosesEnqueueAndFailsStop) {
  ScopedEnvVar no_local_cache("CYBER_POD_SCHEMA_DIR", "");
  ResetTransport();
  auto mock = std::make_shared<MockRpcBackend>();
  auto* registry = transport::TransportRegistry::Instance();
  ASSERT_TRUE(registry->RegisterBackend(mock));
  struct UnregisterGuard {
    transport::TransportRegistry* reg;
    std::string name;
    ~UnregisterGuard() { reg->UnregisterBackend(name); }
  } guard{registry, mock->Name()};

  const std::string topic_ok = "/pod_mcap/writer_ok";
  const std::string topic_bad = "/pod_mcap/writer_bad";
  const std::string path = TempPath("writer_fail");
  V11McapRecordOptions ropts;
  ropts.output_path = path;
  ropts.record_all = true;
  ropts.white_channels = {topic_ok};
  ropts.pinned_backend = mock->Name();

  V11McapRecorder recorder;
  std::string err;
  ASSERT_TRUE(recorder.Start(ropts, mock, &err)) << err;
  const std::string seed = "seed-frame";
  transport::MessageInfo info;
  ASSERT_TRUE(mock->Publish(topic_ok, seed.data(), seed.size(), info));
  ASSERT_TRUE(WaitFor([&]() { return recorder.recorded_messages() >= 1u; }));

  mock->SetThrowOnSubscribe(topic_bad);
  service_discovery::TopologyNodeSnapshot peer;
  peer.node_name = "pod_mcap_fail_peer";
  peer.pid = static_cast<int32_t>(getpid());
  peer.timestamp_ns = static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(
          std::chrono::system_clock::now().time_since_epoch())
          .count());
  peer.writers = {topic_bad};
  peer.channel_backends[topic_bad] = mock->Name();
  std::string peer_wire;
  ASSERT_TRUE(
      service_discovery::SerializeTopologySnapshot(peer, &peer_wire));
  ASSERT_TRUE(mock->Publish(service_discovery::kZenohTopologyAnnounceChannel,
                            peer_wire.data(), peer_wire.size(), info));
  ASSERT_TRUE(WaitFor([&]() { return mock->ThrowSubscribeAttempts() >= 1u; }));
  std::this_thread::sleep_for(std::chrono::milliseconds(50));

  const std::string late = "late-frame";
  ASSERT_TRUE(mock->Publish(topic_ok, late.data(), late.size(), info));
  std::this_thread::sleep_for(std::chrono::milliseconds(50));
  EXPECT_EQ(recorder.recorded_messages(), 1u);

  err.clear();
  EXPECT_FALSE(recorder.Stop(&err));
  EXPECT_FALSE(err.empty());

  McapReader reader;
  ASSERT_TRUE(reader.OpenAndReadAll(path, &err)) << err;
  ASSERT_EQ(reader.messages().size(), 1u);
  EXPECT_EQ(reader.messages()[0].data, seed);
  std::error_code ec;
  std::filesystem::remove(path, ec);
  PodSchemaRegistry::Instance()->ClearForTest();
}

TEST(PodMcapRecorderTest, RemoteQueryExceptionIsNonFatalForWriter) {
  ScopedEnvVar no_local_cache("CYBER_POD_SCHEMA_DIR", "");
  ResetTransport();
  auto mock = std::make_shared<MockRpcBackend>();
  mock->SetThrowOnSchemaCalls(true);

  const std::string topic = "/pod_mcap/query_throw";
  const std::string path = TempPath("query_throw");
  const uint64_t type_hash = 0x2222333344445556ULL;
  const uint64_t layout_hash = 0x666677778888999AULL;
  const std::string wire1 = MakeManualPodWire(type_hash, 1, 8, layout_hash,
                                              std::string("FRAME001"));
  const std::string wire2 = MakeManualPodWire(type_hash, 1, 8, layout_hash,
                                              std::string("FRAME002"));

  V11McapRecordOptions ropts;
  ropts.output_path = path;
  ropts.white_channels = {topic};
  ropts.pinned_backend = "local";

  V11McapRecorder recorder;
  std::string err;
  ASSERT_TRUE(recorder.Start(ropts, mock, &err)) << err;
  ASSERT_TRUE(PublishLocal(topic, wire1));
  ASSERT_TRUE(WaitFor([&]() { return recorder.recorded_messages() >= 1u; }));
  ASSERT_TRUE(PublishLocal(topic, wire2));
  ASSERT_TRUE(WaitFor([&]() { return recorder.recorded_messages() >= 2u; }));
  EXPECT_TRUE(recorder.Stop(&err)) << err;
  EXPECT_EQ(recorder.recorded_messages(), 2u);
  EXPECT_EQ(recorder.dropped_messages(), 0u);

  McapReader reader;
  ASSERT_TRUE(reader.OpenAndReadAll(path, &err)) << err;
  EXPECT_TRUE(reader.schemas().empty());
  ASSERT_EQ(reader.messages().size(), 2u);
  EXPECT_EQ(reader.messages()[0].data, wire1);
  EXPECT_EQ(reader.messages()[1].data, wire2);
  std::error_code ec;
  std::filesystem::remove(path, ec);
  PodSchemaRegistry::Instance()->ClearForTest();
}

}  // namespace
}  // namespace record
}  // namespace cyber
}  // namespace apollo
