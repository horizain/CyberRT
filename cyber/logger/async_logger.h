#ifndef CYBER_GLOG_WRITE_LEN_TYPE
#define CYBER_GLOG_WRITE_LEN_TYPE size_t
#endif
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

#ifndef CYBER_LOGGER_ASYNC_LOGGER_H_
#define CYBER_LOGGER_ASYNC_LOGGER_H_

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <ctime>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include "glog/logging.h"

#include "cyber/common/macros.h"
#include "cyber/logger/log_file_object.h"

namespace apollo {
namespace cyber {
namespace logger {

/**
 * @class AsyncLogger
 * @brief .
 * Wrapper for a glog Logger which asynchronously writes log messages.
 * This class starts a new thread responsible for forwarding the messages
 * to the logger, and performs double buffering. Writers append to the
 * current buffer and then wake up the logger thread. The logger swaps in
 * a new buffer and writes any accumulated messages to the wrapped
 * Logger.
 *
 * This double-buffering design dramatically improves performance, especially
 * for logging messages which require flushing the underlying file (i.e WARNING
 * and above for default). The flush can take a couple of milliseconds, and in
 * some cases can even block for hundreds of milliseconds or more. With the
 * double-buffered approach, threads can proceed with useful work while the IO
 * thread blocks.
 *
 * The semantics provided by this wrapper are slightly weaker than the default
 * glog semantics. By default, glog will immediately (synchronously) flush
 * WARNING
 * and above to the underlying file, whereas here we are deferring that flush to
 * a separate thread. This means that a crash just after a 'LOG_WARN' would
 * may be missing the message in the logs, but the perf benefit is probably
 * worth it. We do take care that a glog FATAL message flushes all buffered log
 * messages before exiting.
 *
 * @warning The logger limits the total amount of buffer space, so if the
 * underlying log blocks for too long, eventually the threads generating the log
 * messages will block as well. This prevents runaway memory usage.
 */
class AsyncLogger : public google::base::Logger {
 public:
  explicit AsyncLogger(google::base::Logger* wrapped);

  ~AsyncLogger();

  /**
   * @brief start the async logger
   */
  void Start();

  /**
   * @brief Stop the thread and drain any buffered messages. Safe to call
   * multiple times or before Start().
   */
  void Stop();

  /**
   * @brief Write a message to the log. Start() must have been called.
   *
   * @param force_flush is set by the GLog library based on the configured
   * '--logbuflevel' flag.
   * Any messages logged at the configured level or higher result in
   * 'force_flush' being set to true, indicating that the message should be
   * immediately written to the log rather than buffered in memory.
   * @param timestamp is the time of write a message
   * @param message is the info to be written
   * @param message_len is the length of message
   */
  void Write(bool force_flush, time_t timestamp, const char* message,
             CYBER_GLOG_WRITE_LEN_TYPE message_len) override;

  /**
   * @brief Flush any buffered messages.
   */
  void Flush() override;

  /**
   * @brief Get the current LOG file size.
   * The return value is an approximate value since some
   * logged data may not have been flushed to disk yet.
   *
   * @return the log file size
   */
  uint32_t LogSize() override;

  /**
   * @brief get the log thead
   *
   * @return the pointer of log thread
   */
  std::thread* LogThread() { return &log_thread_; }

  uint64_t drop_count() const {
    return drop_count_.load(std::memory_order_acquire);
  }
  uint64_t flush_count() const {
    return flush_count_.load(std::memory_order_acquire);
  }

 private:
  static constexpr size_t kRingCapacity = 4096;
  static constexpr size_t kRingMask = kRingCapacity - 1;
  // 448 B inline payload makes sizeof(RingSlot) == 512 B (2.0 MiB total ring).
  static constexpr size_t kInlineMsgBytes = 448;

  struct alignas(64) RingSlot {
    std::atomic<uint64_t> seq{0};
    time_t ts = 0;
    int32_t level = 0;
    size_t len = 0;
    bool uses_overflow = false;
    char inline_data[kInlineMsgBytes];
    std::string overflow_data;
  };

  struct BatchItem {
    time_t ts = 0;
    int32_t level = 0;
    std::string message;
  };

  void EnqueueMessage(time_t timestamp, const char* message, size_t len);
  void RunThread();
  size_t DrainRing();
  void FlushBatch(std::vector<BatchItem>* batch);

  google::base::Logger* const wrapped_;
  std::thread log_thread_;

  // Count of how many times the writer thread has flushed non-empty batches.
  std::atomic<uint64_t> flush_count_{0};

  // Count of log messages dropped when the bounded lock-free ring is full.
  std::atomic<uint64_t> drop_count_{0};

  // Bounded lock-free MPSC ring buffer.
  std::unique_ptr<RingSlot[]> ring_;
  alignas(64) std::atomic<uint64_t> enqueue_pos_{0};
  alignas(64) uint64_t dequeue_pos_{0};
  alignas(64) std::atomic<uint64_t> flushed_pos_{0};

  // Tracks active producers in Write() so Stop() drains deterministically.
  alignas(64) std::atomic<uint32_t> in_flight_writers_{0};

  // Consumer sleep/wake coordination (Dekker seq_cst fast path).
  alignas(64) std::atomic<bool> consumer_sleeping_{false};
  std::mutex wake_mtx_;
  std::condition_variable wake_cv_;

  // Notifies Flush() callers once flushed_pos_ advances.
  std::mutex flush_wait_mtx_;
  std::condition_variable flush_wait_cv_;

  // Serializes Stop() calls for idempotency.
  std::mutex stop_mtx_;

  // Protects module_logger_map_ for this instance.
  std::mutex module_logger_mutex_;

  // Reusable batch buffer owned exclusively by consumer / Stop().
  std::vector<BatchItem> batch_buf_;

  // Trigger for the logger thread to stop.
  enum State { INITTED, RUNNING, STOPPED };
  std::atomic<State> state_{INITTED};
  std::unordered_map<std::string, std::unique_ptr<LogFileObject>>
      module_logger_map_;

  DISALLOW_COPY_AND_ASSIGN(AsyncLogger);
};

}  // namespace logger
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_LOGGER_ASYNC_LOGGER_H_
