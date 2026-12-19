/******************************************************************************
 * Copyright 2018 The Apollo Authors. All Rights Reserved.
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

#include "cyber/logger/async_logger.h"

#include <atomic>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "gtest/gtest.h"

#include "glog/logging.h"

#include "cyber/common/log.h"

namespace apollo {
namespace cyber {
namespace logger {

namespace {

std::string MakeLogMessage(const char* module, const std::string& body) {
  std::string message = "I0909 99:99:99.999999 99999 logger_test.cc:999] ";
  message.append(LEFT_BRACKET);
  message.append(module);
  message.append(RIGHT_BRACKET);
  message.append(body);
  return message;
}

class ScopedLogDir {
 public:
  ScopedLogDir() : old_log_dir_(FLAGS_log_dir) {
    std::string tmpl = ::testing::TempDir();
    if (!tmpl.empty() && tmpl.back() != '/') {
      tmpl.push_back('/');
    }
    tmpl += "cyber_async_logger_test_XXXXXX";
    std::vector<char> path(tmpl.begin(), tmpl.end());
    path.push_back('\0');
    if (mkdtemp(path.data()) != nullptr) {
      path_ = path.data();
      FLAGS_log_dir = path_;
    }
  }

  ~ScopedLogDir() {
    FLAGS_log_dir = old_log_dir_;
    if (!path_.empty()) {
      std::error_code ec;
      std::filesystem::remove_all(path_, ec);
    }
  }

  const std::string& path() const { return path_; }

 private:
  std::string old_log_dir_;
  std::string path_;
};

std::string ReadModuleLogFile(const std::string& dir,
                              const std::string& module) {
  std::string content;
  const std::string prefix = module + ".log.INFO.";
  for (const auto& entry : std::filesystem::directory_iterator(dir)) {
    if (entry.is_symlink() || !entry.is_regular_file() ||
        entry.path().filename().string().rfind(prefix, 0) != 0) {
      continue;
    }
    std::ifstream input(entry.path(), std::ios::binary);
    std::ostringstream buffer;
    buffer << input.rdbuf();
    content.append(buffer.str());
  }
  return content;
}

}  // namespace

TEST(AsyncLoggerTest, WriteAndFlush) {
  AsyncLogger logger(google::base::GetLogger(google::INFO));

  // write in stop state
  time_t timep;
  time(&timep);
  std::string message = "I0909 99:99:99.999999 99999 logger_test.cc:999] ";
  message.append(LEFT_BRACKET);
  message.append("AsyncLoggerTest");
  message.append(RIGHT_BRACKET);
  message.append("async logger test message\n");
  logger.Write(false, timep, message.c_str(),
               static_cast<int>(message.length()));
  EXPECT_EQ(logger.LogSize(), 0);  // always zero

  // write in start state
  logger.Start();
  logger.Write(true, timep, message.c_str(),
               static_cast<int>(message.length()));
  EXPECT_EQ(logger.LogSize(), 0);  // always zero

  // flush
  logger.Flush();
  EXPECT_EQ(logger.LogSize(), 0);  // always zero

  logger.Stop();
}

TEST(AsyncLoggerTest, SetLoggerToGlog) {
  google::InitGoogleLogging("AsyncLoggerTest2");
  google::SetLogDestination(google::ERROR, "");
  google::SetLogDestination(google::WARNING, "");
  google::SetLogDestination(google::FATAL, "");
  // Follow InitLogger/StopLogger: restore the original destination before
  // destroying the wrapper. glog 0.4 does not delete the replacement.
  {
    auto* previous = google::base::GetLogger(FLAGS_minloglevel);
    AsyncLogger logger(previous);
    google::base::SetLogger(FLAGS_minloglevel, &logger);
    logger.Start();
    ALOG_MODULE("AsyncLoggerTest2", INFO) << "test set async logger to glog";
    ALOG_MODULE("AsyncLoggerTest2", WARN) << "test set async logger to glog";
    ALOG_MODULE("AsyncLoggerTest2", ERROR) << "test set async logger to glog";
    logger.Stop();
    google::base::SetLogger(FLAGS_minloglevel, previous);
  }
  google::ShutdownGoogleLogging();
}

TEST(AsyncLoggerTest, MultiProducerFlushAndStop) {
  ScopedLogDir log_dir;
  ASSERT_FALSE(log_dir.path().empty());

  constexpr const char* kModule = "AsyncLoggerConcurrent";
  constexpr int kWriterCount = 4;
  constexpr int kPreStopPerWriter = 25;
  constexpr int kPostStopPerWriter = 200;

  {
    AsyncLogger logger(google::base::GetLogger(google::INFO));
    logger.Start();

    std::atomic<bool> stop_flushing{false};
    std::thread flusher([&logger, &stop_flushing]() {
      while (!stop_flushing.load(std::memory_order_acquire)) {
        logger.Flush();
        std::this_thread::yield();
      }
    });

    std::atomic<int> pre_stop_done{0};
    std::atomic<int> post_started{0};
    std::atomic<bool> start_post{false};
    std::vector<std::thread> writers;
    writers.reserve(kWriterCount);
    for (int i = 0; i < kWriterCount; ++i) {
      writers.emplace_back([&, i]() {
        const time_t timestamp = time(nullptr);
        for (int j = 0; j < kPreStopPerWriter; ++j) {
          const std::string message = MakeLogMessage(
              kModule, "pre-" + std::to_string(i) + "-" + std::to_string(j) +
                           "\n");
          logger.Write(false, timestamp, message.c_str(),
                       static_cast<int>(message.length()));
        }
        pre_stop_done.fetch_add(1, std::memory_order_release);
        while (!start_post.load(std::memory_order_acquire)) {
          std::this_thread::yield();
        }
        post_started.fetch_add(1, std::memory_order_release);
        for (int j = 0; j < kPostStopPerWriter; ++j) {
          const std::string message = MakeLogMessage(
              kModule, "post-" + std::to_string(i) + "-" + std::to_string(j) +
                           "\n");
          logger.Write(false, timestamp, message.c_str(),
                       static_cast<int>(message.length()));
        }
      });
    }

    while (pre_stop_done.load(std::memory_order_acquire) < kWriterCount) {
      std::this_thread::yield();
    }
    start_post.store(true, std::memory_order_release);
    while (post_started.load(std::memory_order_acquire) < kWriterCount) {
      std::this_thread::yield();
    }
    logger.Stop();
    stop_flushing.store(true, std::memory_order_release);
    flusher.join();
    for (auto& writer : writers) {
      writer.join();
    }
  }

  const std::string content = ReadModuleLogFile(log_dir.path(), kModule);
  for (int i = 0; i < kWriterCount; ++i) {
    for (int j = 0; j < kPreStopPerWriter; ++j) {
      const std::string marker =
          "pre-" + std::to_string(i) + "-" + std::to_string(j) + "\n";
      EXPECT_NE(content.find(marker), std::string::npos) << marker;
    }
  }
}

TEST(AsyncLoggerTest, InlineOverflowUnknownPrefixAndIdempotentStop) {
  ScopedLogDir log_dir;
  ASSERT_FALSE(log_dir.path().empty());

  constexpr const char* kModule = "AsyncLoggerOverflow";
  const std::string big_payload(1200, 'A');
  const std::string small_msg = MakeLogMessage(kModule, "small-entry\n");
  const std::string big_msg = MakeLogMessage(kModule, big_payload + "\n");
  const std::string unknown_prefix =
      "X0909 99:99:99.999999 99999 logger_test.cc:1] " +
      std::string(LEFT_BRACKET) + kModule + RIGHT_BRACKET + "unknown-lvl\n";

  {
    AsyncLogger logger(google::base::GetLogger(google::INFO));
    logger.Start();
    const time_t ts = time(nullptr);
    logger.Write(false, ts, small_msg.c_str(),
                 static_cast<int>(small_msg.size()));
    logger.Write(false, ts, big_msg.c_str(), static_cast<int>(big_msg.size()));
    logger.Write(false, ts, unknown_prefix.c_str(),
                 static_cast<int>(unknown_prefix.size()));
    logger.Stop();
    // Idempotent second Stop() must not crash or double-join.
    logger.Stop();
    EXPECT_GT(logger.flush_count(), 0U);
    EXPECT_EQ(logger.drop_count(), 0U);
  }

  const std::string content = ReadModuleLogFile(log_dir.path(), kModule);
  EXPECT_NE(content.find("small-entry\n"), std::string::npos);
  EXPECT_NE(content.find(big_payload), std::string::npos);
  EXPECT_NE(content.find("unknown-lvl\n"), std::string::npos);
}

TEST(AsyncLoggerTest, NeverStartedDestructorAndFlushAndFatalSentinel) {
  // Never-started logger must destruct cleanly.
  {
    AsyncLogger unstarted(google::base::GetLogger(google::INFO));
    EXPECT_EQ(unstarted.flush_count(), 0U);
    EXPECT_EQ(unstarted.drop_count(), 0U);
  }

  ScopedLogDir log_dir;
  ASSERT_FALSE(log_dir.path().empty());
  constexpr const char* kModule = "AsyncLoggerFlushFatal";

  {
    AsyncLogger logger(google::base::GetLogger(google::INFO));
    logger.Start();
    const time_t ts = time(nullptr);
    const std::string m1 = MakeLogMessage(kModule, "before-flush\n");
    logger.Write(false, ts, m1.c_str(), static_cast<int>(m1.size()));
    // Flush() must drain ring-buffered entries to disk before Stop().
    logger.Flush();
    const std::string mid_content = ReadModuleLogFile(log_dir.path(), kModule);
    EXPECT_NE(mid_content.find("before-flush\n"), std::string::npos);

    const std::string m2 = MakeLogMessage(kModule, "before-fatal\n");
    logger.Write(false, ts, m2.c_str(), static_cast<int>(m2.size()));
    // FATAL sentinel with nullptr message must trigger Stop() and drain.
    logger.Write(true, 0, nullptr, 0);
  }

  const std::string final_content = ReadModuleLogFile(log_dir.path(), kModule);
  EXPECT_NE(final_content.find("before-fatal\n"), std::string::npos);
}

}  // namespace logger
}  // namespace cyber
}  // namespace apollo
