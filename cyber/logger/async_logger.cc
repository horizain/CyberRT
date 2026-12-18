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

#include <cstdlib>
#include <string>
#include <thread>
#include <unordered_map>

#include "cyber/base/macros.h"
#include "cyber/logger/logger_util.h"

namespace apollo {
namespace cyber {
namespace logger {

static const std::unordered_map<char, int> log_level_map = {
    {'F', 3}, {'E', 2}, {'W', 1}, {'I', 0}};

namespace {

class SpinLockGuard {
 public:
  explicit SpinLockGuard(std::atomic_flag& flag) : flag_(flag) {
    while (flag_.test_and_set(std::memory_order_acquire)) {
      cpu_relax();
    }
  }

  ~SpinLockGuard() { flag_.clear(std::memory_order_release); }

  SpinLockGuard(const SpinLockGuard&) = delete;
  SpinLockGuard& operator=(const SpinLockGuard&) = delete;

 private:
  std::atomic_flag& flag_;
};

std::mutex module_logger_mutex;

}  // namespace

AsyncLogger::AsyncLogger(google::base::Logger* wrapped) : wrapped_(wrapped) {
  active_buf_.reset(new std::deque<Msg>());
  flushing_buf_.reset(new std::deque<Msg>());
}

AsyncLogger::~AsyncLogger() { Stop(); }

void AsyncLogger::Start() {
  CHECK_EQ(state_.load(std::memory_order_acquire), INITTED);
  state_.store(RUNNING, std::memory_order_release);
  log_thread_ = std::thread(&AsyncLogger::RunThread, this);
  // std::cout << "Async Logger Start!" << std::endl;
}

void AsyncLogger::Stop() {
  {
    SpinLockGuard lock(flag_);
    state_.store(STOPPED, std::memory_order_release);
  }
  if (log_thread_.joinable()) {
    log_thread_.join();
  }

  FlushBuffer(active_buf_);
  FlushBuffer(flushing_buf_);
  ACHECK(active_buf_->empty());
  ACHECK(flushing_buf_->empty());
  // std::cout << "Async Logger Stop!" << std::endl;
}

void AsyncLogger::Write(bool force_flush, time_t timestamp, const char* message,
                        CYBER_GLOG_WRITE_LEN_TYPE message_len) {
  if (cyber_unlikely(state_.load(std::memory_order_acquire) != RUNNING)) {
    // std::cout << "Async Logger not running!" << std::endl;
    return;
  }
  if (message_len > 0) {
    auto msg_str = std::string(message, message_len);
    const int level = log_level_map.at(message[0]);
    {
      SpinLockGuard lock(flag_);
      if (cyber_unlikely(state_.load(std::memory_order_acquire) != RUNNING)) {
        return;
      }
      active_buf_->emplace_back(timestamp, std::move(msg_str), level);
    }
  }

  if (force_flush && timestamp == 0 && message && message_len == 0) {
    Stop();
  }
}

void AsyncLogger::Flush() {
  std::lock_guard<std::mutex> lock(module_logger_mutex);
  for (auto& module_logger : module_logger_map_) {
    module_logger.second->Flush();
  }
}

uint32_t AsyncLogger::LogSize() { return wrapped_->LogSize(); }

void AsyncLogger::RunThread() {
  while (state_.load(std::memory_order_acquire) == RUNNING) {
    {
      SpinLockGuard lock(flag_);
      active_buf_.swap(flushing_buf_);
    }
    FlushBuffer(flushing_buf_);
    bool should_sleep = false;
    {
      SpinLockGuard lock(flag_);
      should_sleep = active_buf_->size() < 800;
    }
    if (should_sleep) {
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
  }
}

void AsyncLogger::FlushBuffer(const std::unique_ptr<std::deque<Msg>>& buffer) {
  std::lock_guard<std::mutex> lock(module_logger_mutex);
  std::string module_name = "";
  while (!buffer->empty()) {
    auto& msg = buffer->front();
    FindModuleName(&(msg.message), &module_name);

    if (module_logger_map_.find(module_name) == module_logger_map_.end()) {
      std::string file_name = module_name + ".log.INFO.";
      if (!FLAGS_log_dir.empty()) {
        file_name = FLAGS_log_dir + "/" + file_name;
      }
      module_logger_map_[module_name].reset(
          new LogFileObject(google::INFO, file_name.c_str()));
      module_logger_map_[module_name]->SetSymlinkBasename(module_name.c_str());
    }
    const bool force_flush = msg.level > 0;
    module_logger_map_.find(module_name)
        ->second->Write(force_flush, msg.ts, msg.message.data(),
                        static_cast<int>(msg.message.size()));
    buffer->pop_front();
  }
  for (auto& module_logger : module_logger_map_) {
    module_logger.second->Flush();
  }
}

}  // namespace logger
}  // namespace cyber
}  // namespace apollo
