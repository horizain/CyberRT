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

#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <string>
#include <thread>
#include <vector>

#include <gtest/gtest.h>

#include "cyber/common/global_data.h"
#include "cyber/message/pod_schema.h"
#include "cyber/message/pod_traits.h"
#include "cyber/node/writer.h"
#include "cyber/proto/role_attributes.pb.h"
#include "cyber/record/mcap_reader.h"
#include "cyber/tools/cyber_recorder/mcap_engine.h"
#include "cyber/transport/backend/transport_backend.h"

namespace pod_roundtrip_test {

struct PodClock {
  uint64_t timestamp_ns;
};

struct RoundtripPod {
  PodClock clock;
  uint32_t seq;
  int32_t status;
  float ax;
  float ay;
};

}  // namespace pod_roundtrip_test

CYBER_DEFINE_POD_MESSAGE(pod_roundtrip_test::RoundtripPod, 1)

namespace apollo {
namespace cyber {
namespace record {
namespace {

#if defined(CYBER_RECORDER_BIN)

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

class ScopedTempPath {
 public:
  explicit ScopedTempPath(const std::string& suffix) {
    path_ = std::filesystem::temp_directory_path() /
            ("cyber_pod_roundtrip_" + std::to_string(getpid()) + suffix);
  }
  ~ScopedTempPath() {
    std::error_code ec;
    std::filesystem::remove(path_, ec);
  }
  const std::string path() const { return path_.string(); }

 private:
  std::filesystem::path path_;
};

struct CommandResult {
  bool exited = false;
  int exit_code = -1;
  std::string out;
};

CommandResult RunRecorder(const std::vector<std::string>& args) {
  CommandResult result;
  int pipefd[2] = {-1, -1};
  if (::pipe(pipefd) != 0) return result;
  const pid_t pid = ::fork();
  if (pid < 0) {
    ::close(pipefd[0]);
    ::close(pipefd[1]);
    return result;
  }
  if (pid == 0) {
    ::close(pipefd[0]);
    ::dup2(pipefd[1], STDOUT_FILENO);
    ::close(pipefd[1]);
    ::setenv("CYBER_POD_SCHEMA_DIR", "", 1);
    ::unsetenv("CYBER_PATH");
    std::vector<char*> argv;
    argv.reserve(args.size() + 2);
    char prog[] = "cyber_recorder";
    argv.push_back(prog);
    std::vector<std::string> storage = args;
    for (auto& a : storage) argv.push_back(a.data());
    argv.push_back(nullptr);
    ::execv(CYBER_RECORDER_BIN, argv.data());
    _exit(127);
  }
  ::close(pipefd[1]);
  char buf[512];
  while (true) {
    const ssize_t n = ::read(pipefd[0], buf, sizeof(buf));
    if (n > 0) {
      result.out.append(buf, static_cast<std::size_t>(n));
    } else if (n == 0) {
      break;
    } else if (errno != EINTR) {
      break;
    }
  }
  ::close(pipefd[0]);
  int status = 0;
  int rc = 0;
  do {
    rc = ::waitpid(pid, &status, 0);
  } while (rc < 0 && errno == EINTR);
  if (rc > 0 && WIFEXITED(status)) {
    result.exited = true;
    result.exit_code = WEXITSTATUS(status);
  }
  return result;
}

std::vector<std::string> SplitLines(const std::string& text) {
  std::vector<std::string> lines;
  std::size_t start = 0;
  while (start <= text.size()) {
    std::size_t end = text.find('\n', start);
    std::string line = text.substr(
        start, end == std::string::npos ? std::string::npos : end - start);
    if (!line.empty() && line.back() == '\r') line.pop_back();
    if (!line.empty()) lines.push_back(std::move(line));
    if (end == std::string::npos) break;
    start = end + 1;
  }
  return lines;
}

std::vector<std::string> SplitCsv(const std::string& line) {
  std::vector<std::string> cols;
  std::size_t start = 0;
  while (true) {
    const std::size_t comma = line.find(',', start);
    cols.push_back(line.substr(
        start, comma == std::string::npos ? std::string::npos : comma - start));
    if (comma == std::string::npos) break;
    start = comma + 1;
  }
  return cols;
}

TEST(PodRoundtripTest, RecorderEmbedsPodSchemaAndDecodeCliReadsCsvAndPlot) {
  constexpr int kFrames = 12;
  constexpr uint64_t kBaseTs = 1797580800123456789ULL;
  const std::string channel = "/v11/pod_roundtrip/imu";

  ScopedTempPath temp_dir("");
  std::error_code ec;
  std::filesystem::create_directories(temp_dir.path(), ec);
  ASSERT_FALSE(ec) << ec.message();
  ScopedEnv schema_dir_env("CYBER_POD_SCHEMA_DIR", temp_dir.path());

  auto* registry = message::PodSchemaRegistry::Instance();
  registry->ClearForTest();
  auto* router = transport::HybridTransportRouter::Global();
  router->ClearRoutes();
  router->SetDefaultBackend("local");

  ScopedTempPath bag(".mcap");
  V11McapRecordOptions ropts;
  ropts.output_path = bag.path();
  ropts.compression = McapCompression::kZstd;
  ropts.white_channels = {channel};
  ropts.pinned_backend = "local";

  V11McapRecorder recorder;
  std::string err;
  ASSERT_TRUE(recorder.Start(ropts, nullptr, &err)) << err;

  {
    proto::RoleAttributes attr;
    attr.set_node_name("pod_roundtrip_pub");
    attr.set_channel_name(channel);
    attr.set_channel_id(common::GlobalData::RegisterChannel(channel));
    attr.mutable_qos_profile()->set_depth(32);
    Writer<pod_roundtrip_test::RoundtripPod> writer(attr);
    ASSERT_TRUE(writer.Init());

    for (int i = 0; i < kFrames; ++i) {
      pod_roundtrip_test::RoundtripPod sample{};
      sample.clock.timestamp_ns = kBaseTs + static_cast<uint64_t>(i) * 1000003ULL;
      sample.seq = static_cast<uint32_t>(1001 + i * 7);
      sample.status = -7 - i;
      sample.ax = 0.25f * static_cast<float>(i + 1);
      sample.ay = -0.5f * static_cast<float>(i + 1);
      ASSERT_TRUE(writer.Write(sample));
      std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    writer.Shutdown();
  }

  for (int w = 0; w < 80 && recorder.recorded_messages() < kFrames; ++w) {
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
  }
  ASSERT_TRUE(recorder.Stop(&err)) << err;
  EXPECT_EQ(recorder.recorded_messages(), static_cast<uint64_t>(kFrames));
  EXPECT_EQ(recorder.dropped_messages(), 0u);

  {
    McapStreamReader reader;
    ASSERT_TRUE(reader.Open(bag.path(), McapReadOptions{}, &err)) << err;
    EXPECT_TRUE(reader.footer_crc_valid());
    EXPECT_EQ(reader.statistics().message_count,
              static_cast<uint64_t>(kFrames));
    bool found_pod_schema = false;
    for (const auto& kv : reader.schemas()) {
      if (kv.second.encoding == "cyber.pod.schema.v1") {
        found_pod_schema = true;
        EXPECT_FALSE(kv.second.data.empty());
      }
    }
    EXPECT_TRUE(found_pod_schema);
    ASSERT_EQ(reader.channels().size(), 1u);
    const auto& ch = reader.channels().begin()->second;
    EXPECT_EQ(ch.topic, channel);
    EXPECT_EQ(ch.message_encoding, "cyber.pod.v1");
    EXPECT_NE(ch.schema_id, 0u);
    if (ch.schema_id != 0u) {
      auto sit = reader.schemas().find(ch.schema_id);
      ASSERT_NE(sit, reader.schemas().end());
      EXPECT_EQ(sit->second.encoding, "cyber.pod.schema.v1");
    }
    reader.Close();
  }

  // Emulate a fresh decoder host: no in-memory schema and no local Tier-2
  // cache; CLI must resolve the schema embedded in the MCAP file.
  registry->ClearForTest();
  std::filesystem::remove_all(temp_dir.path(), ec);
  ::setenv("CYBER_POD_SCHEMA_DIR", "", 1);

  const auto csv = RunRecorder({"decode", "-f", bag.path(), "-c", channel,
                                "--field", "clock.timestamp_ns", "--format",
                                "csv"});
  ASSERT_TRUE(csv.exited);
  ASSERT_EQ(csv.exit_code, 0) << csv.out;
  const auto lines = SplitLines(csv.out);
  ASSERT_EQ(lines.size(), static_cast<std::size_t>(kFrames + 1)) << csv.out;
  EXPECT_EQ(lines[0], "log_time_ns,publish_time_ns,topic,field,value");
  uint64_t prev_log_ns = 0;
  for (int i = 0; i < kFrames; ++i) {
    const auto cols = SplitCsv(lines[static_cast<std::size_t>(i + 1)]);
    ASSERT_EQ(cols.size(), 5u) << lines[static_cast<std::size_t>(i + 1)];
    const uint64_t log_ns = std::strtoull(cols[0].c_str(), nullptr, 10);
    const uint64_t pub_ns = std::strtoull(cols[1].c_str(), nullptr, 10);
    EXPECT_GT(log_ns, 0u);
    EXPECT_GT(pub_ns, 0u);
    EXPECT_GE(log_ns, prev_log_ns);
    prev_log_ns = log_ns;
    EXPECT_EQ(cols[2], channel);
    EXPECT_EQ(cols[3], "clock.timestamp_ns");
    EXPECT_EQ(cols[4], std::to_string(kBaseTs +
                                      static_cast<uint64_t>(i) * 1000003ULL));
  }

  const auto plot = RunRecorder({"decode", "-f", bag.path(), "-c", channel,
                                 "--field", "seq", "--format", "plot"});
  ASSERT_TRUE(plot.exited);
  ASSERT_EQ(plot.exit_code, 0) << plot.out;
  EXPECT_FALSE(SplitLines(plot.out).empty());
  EXPECT_NE(plot.out.find("N=12"), std::string::npos) << plot.out;
  EXPECT_NE(plot.out.find("last=1078"), std::string::npos) << plot.out;

  registry->ClearForTest();
  router->SetDefaultBackend("local");
  std::filesystem::remove_all(temp_dir.path(), ec);
}

#endif  // CYBER_RECORDER_BIN

}  // namespace
}  // namespace record
}  // namespace cyber
}  // namespace apollo
