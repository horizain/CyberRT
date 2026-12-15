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

#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

#include "gtest/gtest.h"

#include "cyber/transport/shm/block.h"
#include "cyber/transport/shm/futex_notifier.h"
#include "cyber/transport/shm/posix_segment.h"

namespace apollo {
namespace cyber {
namespace transport {

TEST(FutexNotifierTest, NotifyAndListenLowLatency) {
  const std::string shm_name =
      "/cyber_futex_test_" + std::to_string(getpid());
  shm_unlink(shm_name.c_str());

  FutexNotifier producer(shm_name);
  FutexNotifier consumer(shm_name);

  constexpr int kCount = 100;
  std::vector<int64_t> latencies_us;
  latencies_us.reserve(kCount);
  std::atomic<int64_t> send_ts_ns{0};

  std::thread reader([&]() {
    for (int i = 0; i < kCount; ++i) {
      ReadableInfo info;
      ASSERT_TRUE(consumer.Listen(500, &info));
      const auto now_ns =
          std::chrono::duration_cast<std::chrono::nanoseconds>(
              std::chrono::steady_clock::now().time_since_epoch())
              .count();
      EXPECT_EQ(info.block_index(), i);
      EXPECT_EQ(info.channel_id(), 42ULL);
      latencies_us.push_back((now_ns - send_ts_ns.load()) / 1000);
    }
  });

  for (int i = 0; i < kCount; ++i) {
    std::this_thread::sleep_for(std::chrono::microseconds(200));
    send_ts_ns.store(std::chrono::duration_cast<std::chrono::nanoseconds>(
                         std::chrono::steady_clock::now().time_since_epoch())
                         .count());
    ReadableInfo info(1, i, 42ULL);
    ASSERT_TRUE(producer.Notify(info));
  }

  reader.join();
  ASSERT_EQ(latencies_us.size(), static_cast<size_t>(kCount));

  int64_t sum = 0;
  for (auto v : latencies_us) {
    sum += v;
  }
  const double avg_us = static_cast<double>(sum) / kCount;
  // Event-driven futex wakeup should be dramatically faster than 50us polling.
  EXPECT_LT(avg_us, 150.0);

  producer.Shutdown();
  consumer.Shutdown();
  shm_unlink(shm_name.c_str());
}

TEST(BlockRecoveryTest, RecoverLockAfterWriterSigkill) {
  void* mem = mmap(nullptr, sizeof(Block), PROT_READ | PROT_WRITE,
                   MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  ASSERT_NE(mem, MAP_FAILED);
  Block* block = new (mem) Block();

  int pipefd[2];
  ASSERT_EQ(pipe(pipefd), 0);

  pid_t child = fork();
  ASSERT_GE(child, 0);
  if (child == 0) {
    close(pipefd[0]);
    if (!block->TryLockForWrite()) {
      _exit(2);
    }
    char ready = '1';
    if (write(pipefd[1], &ready, 1) != 1) {
      _exit(3);
    }
    close(pipefd[1]);
    // Hold write lock indefinitely until SIGKILL.
    while (true) {
      pause();
    }
  }

  close(pipefd[1]);
  char ready = 0;
  ASSERT_EQ(read(pipefd[0], &ready, 1), 1);
  close(pipefd[0]);

  // While child is alive, write lock must NOT be stolen.
  EXPECT_FALSE(block->TryLockForWrite());
  EXPECT_EQ(block->writer_pid(), static_cast<int32_t>(child));

  // SIGKILL the writer holding the lock and reap it.
  ASSERT_EQ(kill(child, SIGKILL), 0);
  int status = 0;
  ASSERT_EQ(waitpid(child, &status, 0), child);

  const auto t0 = std::chrono::steady_clock::now();
  EXPECT_TRUE(block->TryLockForWrite());
  const auto elapsed_ms =
      std::chrono::duration_cast<std::chrono::milliseconds>(
          std::chrono::steady_clock::now() - t0)
          .count();
  EXPECT_LT(elapsed_ms, 100);
  EXPECT_EQ(block->writer_pid(), static_cast<int32_t>(getpid()));

  block->ReleaseWriteLock();
  EXPECT_EQ(block->writer_pid(), 0);
  EXPECT_TRUE(block->TryLockForRead());
  block->ReleaseReadLock();

  block->~Block();
  munmap(mem, sizeof(Block));
}

TEST(PosixSegmentTest, OpenOrCreateAndOpenOnlyRoundTrip) {
  const uint64_t ch_id = 900000ULL + static_cast<uint64_t>(getpid());
  PosixSegment writer(ch_id);
  WritableBlock wb;
  ASSERT_TRUE(writer.AcquireBlockToWrite(256, &wb));
  const char payload[] = "cyber_v11_posix_shm";
  std::memcpy(wb.buf, payload, sizeof(payload));
  wb.block->set_msg_size(sizeof(payload));
  writer.ReleaseWrittenBlock(wb);

  PosixSegment reader(ch_id);
  ReadableBlock rb;
  rb.index = wb.index;
  ASSERT_TRUE(reader.AcquireBlockToRead(&rb));
  EXPECT_EQ(rb.block->msg_size(), sizeof(payload));
  EXPECT_STREQ(reinterpret_cast<const char*>(rb.buf), payload);
  reader.ReleaseReadBlock(rb);
}

}  // namespace transport
}  // namespace cyber
}  // namespace apollo
