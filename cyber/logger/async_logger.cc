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

#include <chrono>
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>
#include <unordered_set>
#include <vector>

#include "cyber/base/macros.h"
#include "cyber/logger/logger_util.h"

namespace apollo {
namespace cyber {
namespace logger {

namespace {

inline int ParseLogLevel(char prefix) {
  switch (prefix) {
    case 'F':
      return 3;
    case 'E':
      return 2;
    case 'W':
      return 1;
    case 'I':
    default:
      return 0;
  }
}

constexpr size_t kMaxBatchSize = 512;

}  // namespace

AsyncLogger::AsyncLogger(google::base::Logger* wrapped) : wrapped_(wrapped) {
  ring_.reset(new RingSlot[kRingCapacity]);
  for (size_t i = 0; i < kRingCapacity; ++i) {
    ring_[i].seq.store(static_cast<uint64_t>(i), std::memory_order_relaxed);
  }
  batch_buf_.reserve(kMaxBatchSize);
}

AsyncLogger::~AsyncLogger() { Stop(); }

void AsyncLogger::Start() {
  State expected = INITTED;
  CHECK(state_.compare_exchange_strong(expected, RUNNING,
                                       std::memory_order_acq_rel));
  log_thread_ = std::thread(&AsyncLogger::RunThread, this);
}

void AsyncLogger::Stop() {
  std::lock_guard<std::mutex> stop_lk(stop_mtx_);
  if (state_.exchange(STOPPED, std::memory_order_seq_cst) == STOPPED) {
    return;
  }

  // Wait for any lock-free producers that passed the RUNNING check to finish
  // publishing their ring slots before we wake & join the consumer thread.
  while (in_flight_writers_.load(std::memory_order_seq_cst) > 0) {
    std::this_thread::yield();
  }

  {
    std::lock_guard<std::mutex> lk(wake_mtx_);
    wake_cv_.notify_all();
  }
  {
    std::lock_guard<std::mutex> lk(flush_wait_mtx_);
    flush_wait_cv_.notify_all();
  }

  if (log_thread_.joinable() &&
      log_thread_.get_id() != std::this_thread::get_id()) {
    log_thread_.join();
  }

  // Drain any entries that were published right before Stop().
  while (DrainRing() > 0) {
  }

  // Ensure every opened module log file is flushed on Stop().
  {
    std::lock_guard<std::mutex> lock(module_logger_mutex_);
    for (auto& module_logger : module_logger_map_) {
      module_logger.second->Flush();
    }
  }
}

void AsyncLogger::EnqueueMessage(time_t timestamp, const char* message,
                                 size_t len) {
  const int32_t level = ParseLogLevel(message[0]);
  uint64_t pos = enqueue_pos_.load(std::memory_order_relaxed);
  RingSlot* slot = nullptr;
  for (;;) {
    slot = &ring_[pos & kRingMask];
    const uint64_t seq = slot->seq.load(std::memory_order_acquire);
    const int64_t diff = static_cast<int64_t>(seq - pos);
    if (diff == 0) {
      if (enqueue_pos_.compare_exchange_weak(
              pos, pos + 1, std::memory_order_relaxed,
              std::memory_order_relaxed)) {
        break;
      }
    } else if (diff < 0) {
      // Bounded ring is full: drop instead of blocking real-time producers.
      drop_count_.fetch_add(1, std::memory_order_relaxed);
      return;
    } else {
      pos = enqueue_pos_.load(std::memory_order_relaxed);
    }
  }

  slot->ts = timestamp;
  slot->level = level;
  slot->len = len;
  if (len <= kInlineMsgBytes) {
    std::memcpy(slot->inline_data, message, len);
    slot->uses_overflow = false;
  } else {
    try {
      slot->overflow_data.assign(message, len);
      slot->uses_overflow = true;
    } catch (...) {
      // Never leave slot->seq unadvanced on allocation failure; degrade to
      // truncated inline copy so the consumer and Flush() cannot deadlock.
      std::memcpy(slot->inline_data, message, kInlineMsgBytes);
      slot->len = kInlineMsgBytes;
      slot->uses_overflow = false;
    }
  }
  slot->seq.store(pos + 1, std::memory_order_release);

  // Dekker seq_cst fence pairs with consumer_sleeping_.store + seq_cst fence
  // in RunThread() so producers skip mutex locking while consumer is active.
  std::atomic_thread_fence(std::memory_order_seq_cst);
  if (consumer_sleeping_.load(std::memory_order_relaxed)) {
    std::lock_guard<std::mutex> lk(wake_mtx_);
    wake_cv_.notify_one();
  }
}

void AsyncLogger::Write(bool force_flush, time_t timestamp, const char* message,
                        CYBER_GLOG_WRITE_LEN_TYPE message_len) {
  if (cyber_unlikely(state_.load(std::memory_order_acquire) != RUNNING)) {
    return;
  }
  if (message_len > 0 && message != nullptr) {
    in_flight_writers_.fetch_add(1, std::memory_order_seq_cst);
    if (cyber_likely(state_.load(std::memory_order_seq_cst) == RUNNING)) {
      EnqueueMessage(timestamp, message, static_cast<size_t>(message_len));
    }
    in_flight_writers_.fetch_sub(1, std::memory_order_release);
  }

  if (force_flush && timestamp == 0 && message_len == 0) {
    Stop();
  }
}

void AsyncLogger::Flush() {
  if (state_.load(std::memory_order_acquire) == RUNNING &&
      std::this_thread::get_id() != log_thread_.get_id()) {
    const uint64_t target = enqueue_pos_.load(std::memory_order_acquire);
    if (flushed_pos_.load(std::memory_order_acquire) < target) {
      {
        std::lock_guard<std::mutex> lk(wake_mtx_);
        wake_cv_.notify_one();
      }
      std::unique_lock<std::mutex> flk(flush_wait_mtx_);
      flush_wait_cv_.wait_for(flk, std::chrono::milliseconds(500), [&]() {
        return flushed_pos_.load(std::memory_order_acquire) >= target ||
               state_.load(std::memory_order_acquire) != RUNNING;
      });
    }
  }
  std::lock_guard<std::mutex> lock(module_logger_mutex_);
  for (auto& module_logger : module_logger_map_) {
    module_logger.second->Flush();
  }
}

uint32_t AsyncLogger::LogSize() { return wrapped_->LogSize(); }

size_t AsyncLogger::DrainRing() {
  batch_buf_.clear();
  while (batch_buf_.size() < kMaxBatchSize) {
    RingSlot& slot = ring_[dequeue_pos_ & kRingMask];
    const uint64_t seq = slot.seq.load(std::memory_order_acquire);
    if (seq != dequeue_pos_ + 1) {
      break;
    }

    BatchItem item;
    item.ts = slot.ts;
    item.level = slot.level;
    if (!slot.uses_overflow) {
      item.message.assign(slot.inline_data, slot.len);
    } else {
      item.message = std::move(slot.overflow_data);
      std::string().swap(slot.overflow_data);
      slot.uses_overflow = false;
    }
    batch_buf_.push_back(std::move(item));

    const uint64_t next_free_seq = dequeue_pos_ + kRingCapacity;
    ++dequeue_pos_;
    // Release slot back to producers immediately before disk I/O.
    slot.seq.store(next_free_seq, std::memory_order_release);
  }

  const size_t drained = batch_buf_.size();
  if (drained > 0) {
    FlushBatch(&batch_buf_);
    flushed_pos_.store(dequeue_pos_, std::memory_order_release);
    flush_count_.fetch_add(1, std::memory_order_release);
    {
      std::lock_guard<std::mutex> flk(flush_wait_mtx_);
      flush_wait_cv_.notify_all();
    }
  }
  return drained;
}

void AsyncLogger::FlushBatch(std::vector<BatchItem>* batch) {
  std::lock_guard<std::mutex> lock(module_logger_mutex_);
  std::string module_name;
  std::unordered_set<LogFileObject*> dirty_loggers;
  for (auto& msg : *batch) {
    module_name.clear();
    FindModuleName(&(msg.message), &module_name);

    auto it = module_logger_map_.find(module_name);
    if (it == module_logger_map_.end()) {
      std::string file_name = module_name + ".log.INFO.";
      if (!FLAGS_log_dir.empty()) {
        file_name = FLAGS_log_dir + "/" + file_name;
      }
      auto obj =
          std::make_unique<LogFileObject>(google::INFO, file_name.c_str());
      obj->SetSymlinkBasename(module_name.c_str());
      it = module_logger_map_.emplace(module_name, std::move(obj)).first;
    }
    const bool force_flush = msg.level > 0;
    it->second->Write(force_flush, msg.ts, msg.message.data(),
                      static_cast<int>(msg.message.size()));
    dirty_loggers.insert(it->second.get());
  }
  for (LogFileObject* logger_obj : dirty_loggers) {
    logger_obj->Flush();
  }
  batch->clear();
}

void AsyncLogger::RunThread() {
  while (state_.load(std::memory_order_acquire) == RUNNING) {
    if (DrainRing() > 0) {
      continue;
    }
    // If a producer claimed a slot ahead of dequeue_pos_ and is still copying
    // its payload, yield briefly instead of parking in cv_.wait_for.
    if (enqueue_pos_.load(std::memory_order_acquire) != dequeue_pos_) {
      std::this_thread::yield();
      continue;
    }

    consumer_sleeping_.store(true, std::memory_order_relaxed);
    std::atomic_thread_fence(std::memory_order_seq_cst);
    const RingSlot& next = ring_[dequeue_pos_ & kRingMask];
    if (next.seq.load(std::memory_order_acquire) != dequeue_pos_ + 1 &&
        enqueue_pos_.load(std::memory_order_acquire) == dequeue_pos_ &&
        state_.load(std::memory_order_acquire) == RUNNING) {
      std::unique_lock<std::mutex> lk(wake_mtx_);
      if (next.seq.load(std::memory_order_acquire) != dequeue_pos_ + 1 &&
          enqueue_pos_.load(std::memory_order_acquire) == dequeue_pos_ &&
          state_.load(std::memory_order_acquire) == RUNNING) {
        wake_cv_.wait_for(lk, std::chrono::milliseconds(5));
      }
    }
    consumer_sleeping_.store(false, std::memory_order_relaxed);
  }
}

}  // namespace logger
}  // namespace cyber
}  // namespace apollo
