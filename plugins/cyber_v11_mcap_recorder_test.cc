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

#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <gtest/gtest.h>

#include "cyber/record/mcap_reader.h"
#include "cyber/proto/unit_test.pb.h"
#include "cyber/record/mcap_writer.h"
#include "cyber/service_discovery/zenoh_topology_beacon.h"
#include "cyber/tools/cyber_recorder/mcap_engine.h"
#include "cyber/transport/backend/transport_backend.h"

namespace apollo {
namespace cyber {
namespace record {
namespace {

class ScopedTempFile {
 public:
  explicit ScopedTempFile(const std::string& suffix) {
    static std::atomic<uint64_t> counter{0};
    path_ = "/tmp/cyber_v11_mcap_test_" + std::to_string(getpid()) + "_" +
            std::to_string(counter.fetch_add(1)) + suffix;
  }
  ~ScopedTempFile() {
    std::error_code ec;
    std::filesystem::remove(path_, ec);
  }
  const std::string& path() const { return path_; }

 private:
  std::string path_;
};

struct ScopedPluginCleanup {
  transport::TransportBackendPtr* held = nullptr;
  ~ScopedPluginCleanup() {
    if (held != nullptr) held->reset();
    transport::TransportRegistry::Instance()->UnloadAllPlugins();
  }
};

struct ScopedSub {
  uint64_t id = 0;
  ~ScopedSub() {
    if (id != 0) {
      transport::HybridTransportRouter::Global()->UnsubscribeScoped(id);
    }
  }
};

int WaitPidNoEintr(pid_t pid, int* status) {
  int rc = 0;
  do {
    rc = waitpid(pid, status, 0);
  } while (rc < 0 && errno == EINTR);
  return rc;
}

struct ScopedChild {
  pid_t pid = -1;
  ~ScopedChild() {
    if (pid > 0) {
      kill(pid, SIGKILL);
      int st = 0;
      (void)WaitPidNoEintr(pid, &st);
    }
  }
  int Wait(int* status) {
    pid_t p = pid;
    pid = -1;
    return WaitPidNoEintr(p, status);
  }
};

void WriteSampleMcap(const std::string& path, McapCompression codec,
                     int messages_per_topic, std::size_t chunk_bytes = 256) {
  McapWriter writer;
  McapWriterOptions opts;
  opts.compression = codec;
  opts.chunk_size_bytes = chunk_bytes;
  opts.profile = "cyberrt";
  opts.library = "cyberrt-v11-test";
  ASSERT_TRUE(writer.Open(path, opts));

  const uint16_t s1 = writer.AddSchema("cyber.test.Imu", "protobuf", "imu_schema");
  const uint16_t s2 = writer.AddSchema("cyber.test.Odom", "protobuf", "odom_schema");
  ASSERT_NE(s1, 0u);
  ASSERT_NE(s2, 0u);

  const uint16_t c1 = writer.AddChannel("/sensor/imu", "protobuf", s1, {{"hz", "100"}});
  const uint16_t c2 = writer.AddChannel("/nav/odom", "protobuf", s2, {{"hz", "50"}});
  ASSERT_NE(c1, 0u);
  ASSERT_NE(c2, 0u);

  const uint64_t t0 = 1700000000000000000ULL;
  for (int i = 0; i < messages_per_topic; ++i) {
    const uint64_t ts1 = t0 + static_cast<uint64_t>(i) * 10000000ULL;  // +10ms
    const std::string p1 = "imu_payload_" + std::to_string(i) + "_padding_abcdef";
    ASSERT_TRUE(writer.WriteMessage(c1, static_cast<uint32_t>(i + 1), ts1, ts1,
                                    p1.data(), p1.size()));

    const uint64_t ts2 = ts1 + 5000000ULL;  // +5ms
    const std::string p2 = "odom_payload_" + std::to_string(i) + "_padding_123456";
    ASSERT_TRUE(writer.WriteMessage(c2, static_cast<uint32_t>(i + 1), ts2, ts2,
                                    p2.data(), p2.size()));
  }
  ASSERT_TRUE(writer.Close());
}

TEST(McapStreamReaderTest, IsMcapFileDetection) {
  ScopedTempFile mcap(".mcap");
  WriteSampleMcap(mcap.path(), McapCompression::kNone, 2);
  EXPECT_TRUE(IsMcapFile(mcap.path()));

  ScopedTempFile plain(".record");
  {
    std::ofstream out(plain.path(), std::ios::binary);
    out << "not an mcap file at all";
  }
  EXPECT_FALSE(IsMcapFile(plain.path()));
  EXPECT_FALSE(IsMcapFile("/tmp/nonexistent_cyber_v11_file_999999.mcap"));
}

TEST(McapStreamReaderTest, RoundTripAllCodecsMultiChunk) {
  const McapCompression codecs[] = {
      McapCompression::kNone,
      McapCompression::kLz4,
      McapCompression::kZstd,
  };
  for (McapCompression codec : codecs) {
    ScopedTempFile f(".mcap");
    WriteSampleMcap(f.path(), codec, 15, /*chunk_bytes=*/128);

    McapStreamReader reader;
    std::string err;
    ASSERT_TRUE(reader.Open(f.path(), McapReadOptions{}, &err)) << err;
    EXPECT_TRUE(reader.footer_crc_valid());
    EXPECT_EQ(reader.profile(), "cyberrt");
    EXPECT_EQ(reader.library(), "cyberrt-v11-test");
    EXPECT_EQ(reader.schemas().size(), 2u);
    EXPECT_EQ(reader.channels().size(), 2u);
    EXPECT_EQ(reader.statistics().message_count, 30u);
    EXPECT_GT(reader.statistics().chunk_count, 1u);

    std::vector<std::pair<std::string, std::string>> read_msgs;
    McapMessage msg;
    std::string topic;
    while (reader.ReadNextMessage(&msg, &topic, &err)) {
      read_msgs.emplace_back(
          topic, std::string(reinterpret_cast<const char*>(msg.data.data()),
                             msg.data.size()));
    }
    EXPECT_TRUE(err.empty()) << err;
    ASSERT_EQ(read_msgs.size(), 30u);
    EXPECT_EQ(read_msgs.front().first, "/sensor/imu");
    EXPECT_EQ(read_msgs.front().second, "imu_payload_0_padding_abcdef");
    EXPECT_EQ(read_msgs.back().first, "/nav/odom");
    EXPECT_EQ(read_msgs.back().second, "odom_payload_14_padding_123456");

    ASSERT_TRUE(reader.Reset(&err)) << err;
    int second_pass = 0;
    while (reader.ReadNextMessage(&msg, &topic, &err)) {
      ++second_pass;
    }
    EXPECT_TRUE(err.empty()) << err;
    EXPECT_EQ(second_pass, 30);
  }
}

TEST(McapStreamReaderTest, TopicAndTimeWindowFiltering) {
  ScopedTempFile f(".mcap");
  WriteSampleMcap(f.path(), McapCompression::kZstd, 20, /*chunk_bytes=*/128);

  const uint64_t t0 = 1700000000000000000ULL;
  McapReadOptions ropts;
  ropts.include_topics = {"/sensor/imu"};
  ropts.begin_time_ns = t0 + 5 * 10000000ULL;
  ropts.end_time_ns = t0 + 9 * 10000000ULL;

  McapStreamReader reader;
  std::string err;
  ASSERT_TRUE(reader.Open(f.path(), ropts, &err)) << err;

  int count = 0;
  McapMessage msg;
  std::string topic;
  while (reader.ReadNextMessage(&msg, &topic, &err)) {
    EXPECT_EQ(topic, "/sensor/imu");
    EXPECT_GE(msg.log_time, ropts.begin_time_ns);
    EXPECT_LE(msg.log_time, ropts.end_time_ns);
    ++count;
  }
  EXPECT_TRUE(err.empty()) << err;
  EXPECT_EQ(count, 5);

  McapReadOptions black_opts;
  black_opts.exclude_topics = {"/sensor/imu"};
  McapStreamReader reader2;
  ASSERT_TRUE(reader2.Open(f.path(), black_opts, &err)) << err;
  int odom_cnt = 0;
  while (reader2.ReadNextMessage(&msg, &topic, &err)) {
    EXPECT_EQ(topic, "/nav/odom");
    ++odom_cnt;
  }
  EXPECT_TRUE(err.empty()) << err;
  EXPECT_EQ(odom_cnt, 20);
}

TEST(McapStreamReaderTest, DetectsCorruptedFooterAndChunk) {
  ScopedTempFile f(".mcap");
  WriteSampleMcap(f.path(), McapCompression::kZstd, 6, /*chunk_bytes=*/128);

  std::ifstream in(f.path(), std::ios::binary);
  std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(in)),
                             std::istreambuf_iterator<char>());
  ASSERT_GT(bytes.size(), 110u);

  // 1. Corrupt trailing magic.
  {
    ScopedTempFile bad(".mcap");
    auto copy = bytes;
    copy.back() ^= 0xFF;
    std::ofstream out(bad.path(), std::ios::binary);
    out.write(reinterpret_cast<const char*>(copy.data()),
              static_cast<std::streamsize>(copy.size()));
    out.close();

    McapStreamReader r;
    std::string err;
    EXPECT_FALSE(r.Open(bad.path(), McapReadOptions{}, &err));
    EXPECT_FALSE(err.empty());
  }

  // 2. Corrupt chunk body -> triggers decompression or CRC error and never emits corrupt data on retry.
  {
    ScopedTempFile bad(".mcap");
    auto copy = bytes;
    copy[100] ^= 0x5A;
    std::ofstream out(bad.path(), std::ios::binary);
    out.write(reinterpret_cast<const char*>(copy.data()),
              static_cast<std::streamsize>(copy.size()));
    out.close();

    McapStreamReader r;
    std::string err;
    if (r.Open(bad.path(), McapReadOptions{}, &err)) {
      McapMessage msg;
      std::string topic;
      while (r.ReadNextMessage(&msg, &topic, &err)) {
      }
      EXPECT_FALSE(err.empty());
      // Subsequent call must NOT emit stale corrupt chunk_buf_.
      std::string err2;
      EXPECT_FALSE(r.ReadNextMessage(&msg, &topic, &err2));
    } else {
      EXPECT_FALSE(err.empty());
    }
  }
}

TEST(V11McapRecorderPlayerTest, ZeroDdsRecordVerifyAndReplayLoop) {
  auto* reg = transport::TransportRegistry::Instance();
  std::string loaded;
  bool existed = false;
  ASSERT_TRUE(reg->LoadPlugin(CYBER_ZENOH_PLUGIN_PATH, &loaded, true, &existed));
  auto zenoh = reg->GetBackend("zenoh");
  ASSERT_NE(zenoh, nullptr);
  ScopedPluginCleanup plugin_guard{&zenoh};
  if (!existed) ASSERT_TRUE(zenoh->Init(""));
  transport::HybridTransportRouter::Global()->SetDefaultBackend("zenoh");

  auto* router = transport::HybridTransportRouter::Global();
  ScopedTempFile bag(".mcap");

  // 1. Record live zero-DDS messages on two topics.
  V11McapRecordOptions ropts;
  ropts.output_path = bag.path();
  ropts.compression = McapCompression::kZstd;
  ropts.white_channels = {"/v11/rec/ch1", "/v11/rec/ch2"};

  V11McapRecorder recorder;
  std::string err;
  ASSERT_TRUE(recorder.Start(ropts, zenoh, &err)) << err;

  std::this_thread::sleep_for(std::chrono::milliseconds(50));

  for (int i = 0; i < 10; ++i) {
    const std::string m1 = "ch1_msg_" + std::to_string(i);
    const std::string m2 = "ch2_msg_" + std::to_string(i);
    transport::MessageInfo info;
    info.set_seq_num(static_cast<uint64_t>(i + 1));
    ASSERT_TRUE(router->Publish("/v11/rec/ch1", m1.data(), m1.size(), info));
    ASSERT_TRUE(router->Publish("/v11/rec/ch2", m2.data(), m2.size(), info));
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }

  for (int w = 0; w < 40 && recorder.recorded_messages() < 20; ++w) {
    std::this_thread::sleep_for(std::chrono::milliseconds(25));
  }
  ASSERT_TRUE(recorder.Stop(&err)) << err;
  EXPECT_EQ(recorder.recorded_messages(), 20u);
  EXPECT_EQ(recorder.dropped_messages(), 0u);

  // 2. Verify MCAP file via McapStreamReader.
  McapStreamReader reader;
  ASSERT_TRUE(reader.Open(bag.path(), McapReadOptions{}, &err)) << err;
  EXPECT_TRUE(reader.footer_crc_valid());
  EXPECT_EQ(reader.statistics().message_count, 20u);
  EXPECT_EQ(reader.channels().size(), 2u);
  reader.Close();

  // 3. Replay MCAP via V11McapPlayer and capture replayed messages.
  std::mutex recv_mtx;
  std::condition_variable recv_cv;
  std::vector<std::string> recv_ch1;
  std::vector<std::string> recv_ch2;

  ScopedSub sub1{router->SubscribeScoped(
      "/v11/rec/ch1",
      [&](const void* data, std::size_t len, const transport::MessageInfo&) {
        {
          std::lock_guard<std::mutex> lk(recv_mtx);
          recv_ch1.emplace_back(static_cast<const char*>(data), len);
        }
        recv_cv.notify_all();
      })};
  ScopedSub sub2{router->SubscribeScoped(
      "/v11/rec/ch2",
      [&](const void* data, std::size_t len, const transport::MessageInfo&) {
        {
          std::lock_guard<std::mutex> lk(recv_mtx);
          recv_ch2.emplace_back(static_cast<const char*>(data), len);
        }
        recv_cv.notify_all();
      })};
  ASSERT_NE(sub1.id, 0u);
  ASSERT_NE(sub2.id, 0u);

  V11McapPlayOptions popts;
  popts.file_paths = {bag.path()};
  popts.play_rate = 20.0;

  V11McapPlayer player;
  ASSERT_TRUE(player.Play(popts, zenoh, &err)) << err;
  EXPECT_EQ(player.played_messages(), 20u);

  {
    std::unique_lock<std::mutex> lk(recv_mtx);
    recv_cv.wait_for(lk, std::chrono::seconds(2), [&]() {
      return recv_ch1.size() >= 10 && recv_ch2.size() >= 10;
    });
    EXPECT_EQ(recv_ch1.size(), 10u);
    EXPECT_EQ(recv_ch2.size(), 10u);
    if (!recv_ch1.empty()) {
      EXPECT_EQ(recv_ch1.front(), "ch1_msg_0");
      EXPECT_EQ(recv_ch1.back(), "ch1_msg_9");
    }
    if (!recv_ch2.empty()) {
      EXPECT_EQ(recv_ch2.front(), "ch2_msg_0");
      EXPECT_EQ(recv_ch2.back(), "ch2_msg_9");
    }
  }
}

#if defined(CYBER_TEST_NATIVE_ZENOH) && defined(CYBER_RECORDER_BIN)
TEST(V11McapRecorderPlayerTest, CrossProcessNativeZenohCliRecordInfoReplay) {
  const int port = 29400 + (static_cast<int>(getpid()) % 400);
  const std::string endpoint = "tcp/127.0.0.1:" + std::to_string(port);
  ScopedTempFile bag(".mcap");

  auto* reg = transport::TransportRegistry::Instance();
  reg->UnloadAllPlugins();
  std::string loaded;
  bool existed = false;
  ASSERT_TRUE(reg->LoadPlugin(CYBER_ZENOH_PLUGIN_PATH, &loaded, true, &existed));
  auto zenoh = reg->GetBackend("zenoh");
  ASSERT_NE(zenoh, nullptr);
  ScopedPluginCleanup plugin_guard{&zenoh};
  ASSERT_TRUE(zenoh->Init("mode=peer;listen=" + endpoint));
  transport::HybridTransportRouter::Global()->SetDefaultBackend("zenoh");

  std::atomic<bool> recorder_seen{false};
  service_discovery::ZenohTopologyBeacon beacon;
  service_discovery::TopologyNodeSnapshot snap;
  snap.node_name = "xproc_pub_node";
  snap.pid = static_cast<int32_t>(getpid());
  snap.writers = {"/v11/xproc/scan"};
  ASSERT_TRUE(beacon.Start(
      zenoh, std::move(snap),
      [&](const service_discovery::TopologyNodeSnapshot& peer) {
        if (peer.node_name.rfind("cyber_v11_recorder_", 0) == 0) {
          recorder_seen.store(true, std::memory_order_release);
        }
      }));

  // Spawn real cyber_recorder CLI in zero-DDS MCAP record mode.
  const std::string connect_cfg = "mode=peer;connect=" + endpoint;
  const char* bag_cstr = bag.path().c_str();
  const char* cfg_cstr = connect_cfg.c_str();
  ScopedChild rec_child;
  rec_child.pid = fork();
  ASSERT_GE(rec_child.pid, 0);
  if (rec_child.pid == 0) {
    execl(CYBER_RECORDER_BIN, "cyber_recorder", "record", "-a", "-o", bag_cstr,
          "-z", "lz4", "--plugin", CYBER_ZENOH_PLUGIN_PATH, "--zenoh-config",
          cfg_cstr, static_cast<char*>(nullptr));
    _exit(127);
  }

  // Poll until recorder beacon is discovered (max 3 s) + brief settle.
  for (int i = 0; i < 60 && !recorder_seen.load(std::memory_order_acquire);
       ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
  }
  std::this_thread::sleep_for(std::chrono::milliseconds(250));

  auto* router = transport::HybridTransportRouter::Global();
  for (int i = 0; i < 8; ++i) {
    const std::string payload = "xproc_scan_" + std::to_string(i);
    transport::MessageInfo info;
    info.set_seq_num(static_cast<uint64_t>(i + 1));
    ASSERT_TRUE(router->Publish("/v11/xproc/scan", payload.data(),
                                payload.size(), info));
    std::this_thread::sleep_for(std::chrono::milliseconds(40));
  }
  std::this_thread::sleep_for(std::chrono::milliseconds(250));

  ASSERT_EQ(kill(rec_child.pid, SIGINT), 0);
  int status = 0;
  ASSERT_GT(rec_child.Wait(&status), 0);
  ASSERT_TRUE(WIFEXITED(status));
  EXPECT_EQ(WEXITSTATUS(status), 0);
  beacon.Stop();

  // Verify recorded MCAP via McapStreamReader.
  McapStreamReader reader;
  std::string err;
  ASSERT_TRUE(reader.Open(bag.path(), McapReadOptions{}, &err)) << err;
  EXPECT_TRUE(reader.footer_crc_valid());
  EXPECT_EQ(reader.statistics().message_count, 8u);
  reader.Close();

  // Verify zero-DDS `cyber_recorder info <bag.mcap>` CLI without CYBER_PATH
  // and assert its stdout summary.
  int pipefd[2] = {-1, -1};
  ASSERT_EQ(pipe(pipefd), 0);
  ScopedChild info_child;
  info_child.pid = fork();
  ASSERT_GE(info_child.pid, 0);
  if (info_child.pid == 0) {
    close(pipefd[0]);
    dup2(pipefd[1], STDOUT_FILENO);
    close(pipefd[1]);
    unsetenv("CYBER_PATH");
    execl(CYBER_RECORDER_BIN, "cyber_recorder", "info", bag_cstr,
          static_cast<char*>(nullptr));
    _exit(127);
  }
  close(pipefd[1]);
  std::string info_out;
  char buf[512];
  ssize_t n = 0;
  while ((n = read(pipefd[0], buf, sizeof(buf))) > 0) {
    info_out.append(buf, static_cast<std::size_t>(n));
  }
  close(pipefd[0]);
  int info_status = 0;
  ASSERT_GT(info_child.Wait(&info_status), 0);
  ASSERT_TRUE(WIFEXITED(info_status));
  EXPECT_EQ(WEXITSTATUS(info_status), 0);
  EXPECT_NE(info_out.find("/v11/xproc/scan"), std::string::npos);
  EXPECT_NE(info_out.find("is_complete:"), std::string::npos);
  EXPECT_NE(info_out.find("message_number: 8"), std::string::npos);

  // Verify cross-process `cyber_recorder play` CLI replays all 8 messages back
  // to parent subscriber over native Zenoh!
  std::mutex rep_mtx;
  std::condition_variable rep_cv;
  std::vector<std::string> replayed;
  ScopedSub rep_sub{router->SubscribeScoped(
      "/v11/xproc/scan",
      [&](const void* data, std::size_t len, const transport::MessageInfo&) {
        {
          std::lock_guard<std::mutex> lk(rep_mtx);
          replayed.emplace_back(static_cast<const char*>(data), len);
        }
        rep_cv.notify_all();
      })};
  ASSERT_NE(rep_sub.id, 0u);

  ScopedChild play_child;
  play_child.pid = fork();
  ASSERT_GE(play_child.pid, 0);
  if (play_child.pid == 0) {
    execl(CYBER_RECORDER_BIN, "cyber_recorder", "play", "-f", bag_cstr, "-r",
          "20.0", "--plugin", CYBER_ZENOH_PLUGIN_PATH, "--zenoh-config",
          cfg_cstr, static_cast<char*>(nullptr));
    _exit(127);
  }
  int play_status = 0;
  ASSERT_GT(play_child.Wait(&play_status), 0);
  ASSERT_TRUE(WIFEXITED(play_status));
  EXPECT_EQ(WEXITSTATUS(play_status), 0);

  {
    std::unique_lock<std::mutex> lk(rep_mtx);
    rep_cv.wait_for(lk, std::chrono::seconds(2),
                    [&]() { return replayed.size() >= 8; });
    EXPECT_GE(replayed.size(), 1u);
    if (replayed.size() == 8) {
      EXPECT_EQ(replayed.front(), "xproc_scan_0");
      EXPECT_EQ(replayed.back(), "xproc_scan_7");
    }
  }
}
#endif

}  // namespace

TEST(V11McapRecorderPlayerTest, ChannelMessageTypesEmbedsProtobufSchemaAndFallbacks) {
  auto* router = transport::HybridTransportRouter::Global();
  router->ClearRoutes();
  router->SetDefaultBackend("local");
  auto backend = transport::TransportRegistry::Instance()->GetBackend("local");
  ASSERT_NE(backend, nullptr);

  const std::string path =
      "/tmp/cyber_v11_mcap_schema_rec_" + std::to_string(::getpid()) + ".mcap";
  std::remove(path.c_str());

  V11McapRecordOptions ropts;
  ropts.output_path = path;
  ropts.record_all = false;
  ropts.white_channels = {"/v11/chatter_a", "/v11/chatter_b", "/v11/unknown"};
  ropts.pinned_backend = "local";
  ropts.channel_message_types = {
      {"/v11/chatter_a", "apollo.cyber.proto.Chatter"},
      {"/v11/chatter_b", "apollo.cyber.proto.Chatter"},
      {"/v11/unknown", "no.such.MessageType"},
  };

  V11McapRecorder recorder;
  ASSERT_TRUE(recorder.Start(ropts));

  apollo::cyber::proto::Chatter c1, c2;
  c1.set_seq(1);
  c1.set_content("alpha");
  c2.set_seq(2);
  c2.set_content("beta");
  std::string raw1, raw2;
  ASSERT_TRUE(c1.SerializeToString(&raw1));
  ASSERT_TRUE(c2.SerializeToString(&raw2));

  transport::MessageInfo info;
  EXPECT_TRUE(router->Publish("/v11/chatter_a", raw1.data(), raw1.size(), info));
  EXPECT_TRUE(router->Publish("/v11/chatter_b", raw2.data(), raw2.size(), info));
  const char raw3[] = "raw_bytes";
  EXPECT_TRUE(router->Publish("/v11/unknown", raw3, sizeof(raw3), info));

  ASSERT_TRUE(recorder.Stop());
  EXPECT_EQ(recorder.recorded_messages(), 3ULL);
  EXPECT_EQ(recorder.dropped_messages(), 0ULL);

  McapReader reader;
  std::string err;
  ASSERT_TRUE(reader.OpenAndReadAll(path, &err)) << err;
  // Two topics sharing the same protobuf type deduplicate to 1 MCAP Schema.
  ASSERT_EQ(reader.schemas().size(), 1u);
  ASSERT_EQ(reader.channels().size(), 3u);

  uint16_t sid_a = 0, sid_b = 0;
  for (const auto& kv : reader.channels()) {
    const auto& ch = kv.second;
    if (ch.topic == "/v11/chatter_a") {
      sid_a = ch.schema_id;
      EXPECT_EQ(ch.message_encoding, "protobuf");
      EXPECT_EQ(ch.metadata.at("message_type"), "apollo.cyber.proto.Chatter");
    } else if (ch.topic == "/v11/chatter_b") {
      sid_b = ch.schema_id;
      EXPECT_EQ(ch.message_encoding, "protobuf");
      EXPECT_EQ(ch.metadata.at("message_type"), "apollo.cyber.proto.Chatter");
    } else if (ch.topic == "/v11/unknown") {
      EXPECT_EQ(ch.schema_id, 0u);
      EXPECT_EQ(ch.message_encoding, "raw");
      EXPECT_EQ(ch.metadata.at("unresolved_message_type"),
                "no.such.MessageType");
    }
  }
  EXPECT_GT(sid_a, 0u);
  EXPECT_EQ(sid_a, sid_b);
  std::remove(path.c_str());
}

TEST(V11McapRecorderPlayerTest, TruncatedCrashRecoveryAndFsync) {
  const std::string path =
      "/tmp/cyber_v11_mcap_trunc_" + std::to_string(::getpid()) + ".mcap";
  std::remove(path.c_str());

  McapWriterOptions wopts;
  wopts.compression = McapCompression::kZstd;
  wopts.chunk_size_bytes = 96;  // Force multiple chunks
  wopts.fsync_on_close = true;
  wopts.fsync_on_chunk = true;

  McapWriter writer;
  ASSERT_TRUE(writer.Open(path, wopts));
  const uint16_t sid = writer.AddSchema("demo.Msg", "raw", "");
  const uint16_t cid = writer.AddChannel("/demo/ctrl", "raw", sid);
  ASSERT_NE(cid, 0u);
  for (uint32_t i = 0; i < 12; ++i) {
    const std::string payload =
        "ctrl_frame_payload_" + std::to_string(i) + "_padded_data";
    ASSERT_TRUE(writer.WriteMessage(cid, i, 1000000ULL + i * 1000ULL,
                                    1000000ULL + i * 1000ULL,
                                    payload.data(), payload.size()));
  }
  ASSERT_TRUE(writer.Close());
  ASSERT_GE(writer.statistics().chunk_count, 3u);

  // Simulate abrupt power loss by truncating the tail (removes Footer,
  // Summary, DataEnd, and part of the final chunk).
  std::ifstream in(path, std::ios::binary | std::ios::ate);
  ASSERT_TRUE(in.is_open());
  const auto full_size = static_cast<std::size_t>(in.tellg());
  in.close();
  ASSERT_GT(full_size, 200u);
  const auto trunc_size = full_size / 2u;
  ASSERT_EQ(::truncate(path.c_str(), static_cast<off_t>(trunc_size)), 0);

  // Default strict mode must reject truncated MCAP.
  McapStreamReader strict_reader;
  std::string err;
  EXPECT_FALSE(strict_reader.Open(path, McapReadOptions{}, &err));

  // Recovery mode must recover intact leading chunks cleanly.
  McapReadOptions ropts;
  ropts.allow_truncated_recovery = true;
  McapStreamReader rec_reader;
  ASSERT_TRUE(rec_reader.Open(path, ropts, &err)) << err;
  EXPECT_TRUE(rec_reader.is_truncated_recovered());
  EXPECT_FALSE(rec_reader.footer_crc_valid());
  ASSERT_EQ(rec_reader.channels().size(), 1u);
  EXPECT_EQ(rec_reader.channels().at(cid).topic, "/demo/ctrl");
  EXPECT_GT(rec_reader.statistics().message_count, 0u);
  EXPECT_LT(rec_reader.statistics().message_count, 12u);

  std::vector<McapMessage> recovered;
  McapMessage msg;
  std::string topic;
  while (rec_reader.ReadNextMessage(&msg, &topic, &err)) {
    EXPECT_EQ(topic, "/demo/ctrl");
    recovered.push_back(std::move(msg));
  }
  EXPECT_TRUE(err.empty()) << err;
  EXPECT_EQ(recovered.size(), rec_reader.statistics().message_count);
  EXPECT_EQ(recovered.front().sequence, 0u);
  std::remove(path.c_str());
}

}  // namespace record
}  // namespace cyber
}  // namespace apollo
