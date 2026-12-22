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

#include <fcntl.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/shm.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <barrier>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <future>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "gtest/gtest.h"

#include "cyber/transport/shm/block.h"
#include "cyber/transport/shm/futex_notifier.h"
#include "cyber/transport/shm/posix_segment.h"
#include "cyber/transport/shm/xsi_segment.h"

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

struct ScopedShmUnlink {
  std::string name;
  explicit ScopedShmUnlink(uint64_t ch_id)
      : name("/cyber_shm_" + std::to_string(ch_id)) {
    ::shm_unlink(name.c_str());
  }
  ~ScopedShmUnlink() { ::shm_unlink(name.c_str()); }
};

struct ScopedChildReaper {
  pid_t pid = -1;
  bool reaped = false;
  explicit ScopedChildReaper(pid_t p) : pid(p) {}
  void MarkReaped() { reaped = true; }
  ~ScopedChildReaper() {
    if (pid > 0 && !reaped) {
      ::kill(pid, SIGKILL);
      int st = 0;
      ::waitpid(pid, &st, 0);
    }
  }
};

struct ScopedEnvVar {
  std::string name;
  bool had_value = false;
  std::string old_value;
  ScopedEnvVar(const char* env_name, const char* value) : name(env_name) {
    const char* old = std::getenv(env_name);
    if (old != nullptr) {
      had_value = true;
      old_value = old;
    }
    if (value == nullptr) {
      ::unsetenv(env_name);
    } else {
      ::setenv(env_name, value, 1);
    }
  }
  ~ScopedEnvVar() {
    if (had_value) {
      ::setenv(name.c_str(), old_value.c_str(), 1);
    } else {
      ::unsetenv(name.c_str());
    }
  }
};

struct ScopedUmask {
  mode_t old_mask;
  explicit ScopedUmask(mode_t mask) : old_mask(::umask(mask)) {}
  ~ScopedUmask() { ::umask(old_mask); }
};

// Only unlinks a resource after the test has created/opened it.
struct ScopedShmUnlinkOnce {
  std::string name;
  bool armed = false;
  explicit ScopedShmUnlinkOnce(const std::string& shm_name) : name(shm_name) {}
  void Arm() { armed = true; }
  ~ScopedShmUnlinkOnce() {
    if (armed) ::shm_unlink(name.c_str());
  }
};

mode_t ShmFilePathMode(const std::string& shm_name) {
  struct stat st {};
  if (::stat(("/dev/shm" + shm_name).c_str(), &st) != 0) return 0;
  return st.st_mode & 0777;
}

void ExpectShmMode(const std::string& shm_name, mode_t expected) {
  struct stat st {};
  ASSERT_EQ(::stat(("/dev/shm" + shm_name).c_str(), &st), 0);
  EXPECT_EQ(st.st_mode & 0777, expected);
  if (expected == 0660) EXPECT_EQ(st.st_gid, getegid());
}

bool SysVShmAvailable() {
  int id = ::shmget(IPC_PRIVATE, 1, IPC_CREAT | 0600);
  if (id == -1) return false;
  ::shmctl(id, IPC_RMID, 0);
  return true;
}

bool XsiKeyInUse(key_t key) { return ::shmget(key, 0, 0) != -1; }

template <typename SegmentT>
struct FailRemoveSegment : SegmentT {
  using SegmentT::SegmentT;
  bool Remove() override { return false; }
};

template <typename SegmentT>
void ExpectRecreateFailureKeepsOldMapping(uint64_t channel_id) {
  FailRemoveSegment<SegmentT> seg(channel_id);
  ASSERT_TRUE(seg.InitOnly(256));
  const uint64_t old_blocks = seg.block_num();
  WritableBlock wb;
  ASSERT_TRUE(seg.AcquireBlockToWrite(256, &wb));
  const char payload[] = "old_mapping_still_valid";
  std::memcpy(wb.buf, payload, sizeof(payload));
  wb.block->set_msg_size(sizeof(payload));
  const uint32_t index = wb.index;
  seg.ReleaseWrittenBlock(wb);

  WritableBlock grown;
  const bool grew = seg.AcquireBlockToWrite(65536, &grown);
  if (grew) seg.ReleaseWrittenBlock(grown);
  EXPECT_FALSE(grew);

  ReadableBlock rb;
  rb.index = index;
  ASSERT_TRUE(seg.AcquireBlockToRead(&rb));
  EXPECT_STREQ(reinterpret_cast<const char*>(rb.buf), payload);
  seg.ReleaseReadBlock(rb);

  WritableBlock again;
  ASSERT_TRUE(seg.AcquireBlockToWrite(256, &again));
  seg.ReleaseWrittenBlock(again);
  EXPECT_EQ(seg.block_num(), old_blocks);
}

enum ChildExitCode {
  kChildOk = 0,
  kChildOpenFailed = 1,
  kChildReadFailed = 2,
  kChildGrowUnexpected = 3,
  kChildOldMappingUnusable = 4,
  kChildSkip = 77,
};

int WaitChildExit(pid_t child) {
  ScopedChildReaper reaper(child);
  int status = 0;
  if (::waitpid(child, &status, 0) != child) return -1;
  reaper.MarkReaped();
  return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

template <typename SegmentT>
void ExpectCrossUidRecreateFailure(uint64_t channel_id) {
  if (geteuid() != 0) GTEST_SKIP() << "requires root to switch uid";
  const std::string lock_name =
      "/cyber_map_lock_" + std::to_string(static_cast<uint32_t>(channel_id));
  if (ShmFilePathMode(lock_name) != 0) {
    GTEST_SKIP() << "stale MappingLock name collision";
  }
  ScopedEnvVar env("CYBER_SHM_GROUP_ACCESS", "1");
  ScopedUmask mask(022);
  ScopedShmUnlinkOnce lock_cleanup(lock_name);
  SegmentT writer(channel_id);
  WritableBlock wb;
  ASSERT_TRUE(writer.AcquireBlockToWrite(256, &wb));
  const char payload[] = "group_shared_payload";
  std::memcpy(wb.buf, payload, sizeof(payload));
  wb.block->set_msg_size(sizeof(payload));
  const uint32_t parent_index = wb.index;
  writer.ReleaseWrittenBlock(wb);

  const int lock_fd =
      ::shm_open(lock_name.c_str(), O_RDWR | O_CREAT | O_EXCL, 0600);
  ASSERT_GE(lock_fd, 0);
  lock_cleanup.Arm();
  ASSERT_EQ(::fchmod(lock_fd, 0660), 0);
  ::close(lock_fd);

  pid_t child = fork();
  ASSERT_GE(child, 0);
  if (child == 0) {
    auto run_peer = [&]() {
      if (setuid(65534) != 0) return kChildSkip;
      SegmentT peer(channel_id);
      if (!peer.InitOnly(256)) return kChildOpenFailed;
      ReadableBlock rb;
      rb.index = parent_index;
      if (!peer.AcquireBlockToRead(&rb)) return kChildReadFailed;
      const bool read_ok =
          rb.block->msg_size() == sizeof(payload) &&
          std::strcmp(reinterpret_cast<const char*>(rb.buf), payload) == 0;
      peer.ReleaseReadBlock(rb);
      if (!read_ok) return kChildReadFailed;
      WritableBlock big;
      if (peer.AcquireBlockToWrite(65536, &big)) {
        peer.ReleaseWrittenBlock(big);
        return kChildGrowUnexpected;
      }
      WritableBlock small;
      if (!peer.AcquireBlockToWrite(256, &small)) {
        return kChildOldMappingUnusable;
      }
      peer.ReleaseWrittenBlock(small);
      return kChildOk;
    };
    _exit(run_peer());
  }
  const int code = WaitChildExit(child);
  if (code == kChildSkip) GTEST_SKIP() << "setuid unavailable";
  EXPECT_EQ(code, kChildOk);

  WritableBlock after;
  ASSERT_TRUE(writer.AcquireBlockToWrite(256, &after));
  writer.ReleaseWrittenBlock(after);
}

TEST(PosixSegmentTest, OpenOrCreateAndOpenOnlyRoundTrip) {
  const uint64_t ch_id = 900000ULL + static_cast<uint64_t>(getpid());
  ScopedShmUnlink cleanup(ch_id);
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

TEST(PosixSegmentTest, RejectsIncompatibleLayoutHeaderOnOpenOnly) {
  static_assert(std::is_standard_layout<State>::value,
                "State must be standard-layout");
  static_assert(std::is_standard_layout<Block>::value,
                "Block must be standard-layout");

  const uint64_t ch_id = 910000ULL + static_cast<uint64_t>(getpid());
  ScopedShmUnlink cleanup(ch_id);
  PosixSegment writer(ch_id);
  WritableBlock wb;
  ASSERT_TRUE(writer.AcquireBlockToWrite(256, &wb));
  writer.ReleaseWrittenBlock(wb);

  const std::string shm_name = "/cyber_shm_" + std::to_string(ch_id);
  const int fd = shm_open(shm_name.c_str(), O_RDWR, 0);
  ASSERT_GE(fd, 0);
  alignas(State) char raw_state[sizeof(State)]{};
  ASSERT_EQ(pread(fd, raw_state, sizeof(raw_state), 0),
            static_cast<ssize_t>(sizeof(raw_state)));
  std::string reason;
  EXPECT_TRUE(State::ValidateRawHeader(raw_state, sizeof(raw_state), &reason))
      << reason;

  // Corrupt the magic header to simulate a stale/incompatible SHM layout.
  uint64_t bad_magic = 0xDEADBEEFCAFEBABEULL;
  ASSERT_EQ(pwrite(fd, &bad_magic, sizeof(bad_magic), 0),
            static_cast<ssize_t>(sizeof(bad_magic)));
  close(fd);

  PosixSegment reader(ch_id);
  ReadableBlock rb;
  rb.index = 0;
  EXPECT_FALSE(reader.AcquireBlockToRead(&rb));
}

TEST(BlockRecoveryTest, RecoverReadLockAfterReaderSigkillAndZombie) {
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
    if (!block->TryLockForRead()) {
      _exit(2);
    }
    char ready = '1';
    if (write(pipefd[1], &ready, 1) != 1) {
      _exit(3);
    }
    close(pipefd[1]);
    while (true) {
      pause();
    }
  }
  ScopedChildReaper reaper(child);

  close(pipefd[1]);
  char ready = 0;
  ASSERT_EQ(read(pipefd[0], &ready, 1), 1);
  close(pipefd[0]);

  // While reader child is alive, writer must NOT steal the block.
  EXPECT_FALSE(block->TryLockForWrite());

  // SIGKILL the reader holding the read lock. Recover BEFORE waitpid() to also
  // exercise the zombie ('Z' with num_threads <= 1) /proc/<pid>/stat path.
  ASSERT_EQ(kill(child, SIGKILL), 0);
  bool recovered = false;
  const auto t0 = std::chrono::steady_clock::now();
  for (int i = 0; i < 100; ++i) {
    if (block->TryLockForWrite()) {
      recovered = true;
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  const auto elapsed_ms =
      std::chrono::duration_cast<std::chrono::milliseconds>(
          std::chrono::steady_clock::now() - t0)
          .count();
  EXPECT_TRUE(recovered);
  EXPECT_LT(elapsed_ms, 500);

  int status = 0;
  ASSERT_EQ(waitpid(child, &status, 0), child);
  reaper.MarkReaped();
  EXPECT_TRUE(WIFSIGNALED(status));
  EXPECT_EQ(WTERMSIG(status), SIGKILL);

  if (recovered) {
    block->ReleaseWriteLock();
  }

  // Verify normal read lock still works cleanly after recovery.
  ASSERT_TRUE(block->TryLockForRead());
  block->ReleaseReadLock();

  block->~Block();
  munmap(mem, sizeof(Block));
}


TEST(BlockRecoveryTest, RecoverReusedPidWriterAndReaderLocks) {
  // Spawn a live child process to simulate a recycled PID whose /proc/<pid>/stat
  // starttime differs from the stale starttime recorded by a crashed holder.
  pid_t child = fork();
  ASSERT_GE(child, 0);
  if (child == 0) {
    while (true) {
      pause();
    }
    _exit(0);
  }
  struct ScopedChild {
    pid_t pid;
    ~ScopedChild() {
      if (pid > 0) {
        kill(pid, SIGKILL);
        int status = 0;
        waitpid(pid, &status, 0);
      }
    }
  } child_guard{child};

  Block block;
  // Stale starttime = 1 tick cannot match a freshly forked child process.
  block.SimulateReusedPidWriterLockForTest(static_cast<int32_t>(child), 1ULL);
  EXPECT_TRUE(block.TryRecoverDeadWriter());
  EXPECT_TRUE(block.TryLockForWrite());
  block.ReleaseWriteLock();

  block.SimulateReusedPidReaderLockForTest(static_cast<int32_t>(child), 1ULL);
  EXPECT_EQ(block.TryRecoverDeadReaders(), 1u);
  EXPECT_TRUE(block.TryLockForWrite());
  block.ReleaseWriteLock();
}

TEST(PosixSegmentTest, RejectsOversizedPayloadAbove32MiB) {
  const uint64_t ch_id = 910000ULL + static_cast<uint64_t>(getpid());
  ScopedShmUnlink cleanup(ch_id);
  PosixSegment writer(ch_id);
  WritableBlock wb;
  const std::size_t over_32m = ShmConf::MaxMessageSize() + 1;
  const std::size_t frame_48m = 48ULL * 1024ULL * 1024ULL;
  EXPECT_FALSE(writer.AcquireBlockToWrite(over_32m, &wb));
  EXPECT_FALSE(writer.AcquireBlockToWrite(frame_48m, &wb));
  EXPECT_FALSE(writer.InitOnly(over_32m));
  EXPECT_FALSE(
      writer.AcquireArenaBlockToWrite(ShmConf::ARENA_MESSAGE_SIZE + 1, &wb));

  // Normal payload and arena payload still succeed with valid capacity.
  ASSERT_TRUE(writer.AcquireBlockToWrite(4096, &wb));
  EXPECT_GE(wb.capacity, 4096u);
  writer.ReleaseWrittenBlock(wb);

  WritableBlock arena_wb;
  ASSERT_TRUE(writer.AcquireArenaBlockToWrite(ShmConf::ARENA_MESSAGE_SIZE,
                                              &arena_wb));
  EXPECT_EQ(arena_wb.capacity, ShmConf::ARENA_MESSAGE_SIZE);
  writer.ReleaseArenaWrittenBlock(arena_wb);
}

TEST(PosixSegmentTest, BoundedAcquireDoesNotSpinForeverWhenPoolExhausted) {
  const uint64_t ch_id = 920000ULL + static_cast<uint64_t>(getpid());
  ScopedShmUnlink cleanup(ch_id);
  PosixSegment writer(ch_id);
  ASSERT_TRUE(writer.InitOnly(1024));
  const uint64_t nblocks = writer.block_num();
  ASSERT_GT(nblocks, 0u);

  // Lock every single block for read to simulate slow consumers saturating pool.
  for (uint64_t i = 0; i < nblocks; ++i) {
    ASSERT_TRUE(writer.LockBlockForReadByIndex(i));
  }

  WritableBlock wb;
  const auto t0 = std::chrono::steady_clock::now();
  EXPECT_FALSE(writer.TryAcquireBlockToWrite(128, &wb, /*timeout_us=*/2000));
  const auto elapsed_ms =
      std::chrono::duration_cast<std::chrono::milliseconds>(
          std::chrono::steady_clock::now() - t0)
          .count();
  EXPECT_LT(elapsed_ms, 500);

  // Release one block -> acquisition immediately succeeds.
  ASSERT_TRUE(writer.ReleaseBlockForReadByIndex(0));
  ASSERT_TRUE(writer.TryAcquireBlockToWrite(128, &wb, /*timeout_us=*/2000));
  EXPECT_EQ(wb.index, 0u);
  writer.ReleaseWrittenBlock(wb);

  for (uint64_t i = 1; i < nblocks; ++i) {
    ASSERT_TRUE(writer.ReleaseBlockForReadByIndex(i));
  }
}

TEST(BlockTest, ReaderRollbackCannotStealAnotherThreadsLease) {
  Block block;
  std::barrier start(6);
  std::vector<std::thread> workers;
  for (int i = 0; i < 6; ++i) {
    workers.emplace_back([&, i] {
      start.arrive_and_wait();
      for (int n = 0; n < 20000; ++n) {
        if (i < 4) {
          if (block.TryLockForRead()) block.ReleaseReadLock();
        } else if (block.TryLockForWriteFast()) {
          block.ReleaseWriteLock();
        }
      }
    });
  }
  for (auto& worker : workers) worker.join();
  ASSERT_TRUE(block.TryLockForWriteFast());
  block.ReleaseWriteLock();
  for (uint32_t i = 0; i < Block::kMaxTrackedReaders; ++i) {
    ASSERT_TRUE(block.TryLockForRead());
  }
  for (uint32_t i = 0; i < Block::kMaxTrackedReaders; ++i) {
    block.ReleaseReadLock();
  }
}

TEST(PosixSegmentTest, ZeroTimeoutOnlyContendsWithItsOwnChannel) {
  struct PausedOpen : PosixSegment {
    using PosixSegment::PosixSegment;
    std::promise<void> entered, resume;
    bool OpenOrCreate() override {
      entered.set_value();
      // Bound the test even if a zero-timeout call starts blocking.
      EXPECT_EQ(resume.get_future().wait_for(std::chrono::seconds(5)),
                std::future_status::ready);
      return false;
    }
  };
  const uint64_t id = 941000ULL + 2ULL * getpid();
  ScopedShmUnlink cleanup(id), other_cleanup(id + 1);
  PausedOpen held(id);
  PosixSegment same(id), other(id + 1);
  ASSERT_TRUE(other.InitOnly(128));
  auto entered = held.entered.get_future();
  std::thread worker([&] { held.InitOnly(128); });
  const auto status = entered.wait_for(std::chrono::seconds(2));
  WritableBlock a, b;
  bool acquired = same.TryAcquireBlockToWrite(128, &a, 0);
  bool grew = other.TryAcquireBlockToWrite(65536, &b, 0);
  held.resume.set_value();
  worker.join();
  EXPECT_EQ(status, std::future_status::ready);
  EXPECT_FALSE(acquired);
  EXPECT_TRUE(grew);
  if (acquired) same.ReleaseWrittenBlock(a);
  if (grew) other.ReleaseWrittenBlock(b);
}

TEST(XsiSegmentTest, Preserves64BitChannelIdAndShares32BitKeyLock) {
  struct InspectableXsiSegment : XsiSegment {
    using XsiSegment::XsiSegment;
    uint64_t inspected_channel_id() const { return channel_id_; }
    uint64_t inspected_mapping_lock_id() const { return mapping_lock_id_; }
  };
  struct PausedXsiOpen : XsiSegment {
    using XsiSegment::XsiSegment;
    std::promise<void> entered, resume;
    bool OpenOrCreate() override {
      entered.set_value();
      EXPECT_EQ(resume.get_future().wait_for(std::chrono::seconds(5)),
                std::future_status::ready);
      return false;
    }
  };

  // Use bit 31 set so key_t (signed 32-bit) is negative, verifying unsigned
  // 32-bit zero-extension matches kernel key_t aliasing without sign drift.
  const uint32_t low_key =
      0x80000000U | (0x00400000U + static_cast<uint32_t>(getpid() & 0xFFFF));
  const uint64_t id_a = (0x10000000ULL << 32) | static_cast<uint64_t>(low_key);
  const uint64_t id_b = (0x20000000ULL << 32) | static_cast<uint64_t>(low_key);

  InspectableXsiSegment seg_a(id_a);
  InspectableXsiSegment seg_b(id_b);
  EXPECT_EQ(seg_a.inspected_channel_id(), id_a);
  EXPECT_EQ(seg_b.inspected_channel_id(), id_b);
  EXPECT_NE(seg_a.inspected_channel_id(), seg_b.inspected_channel_id());
  EXPECT_EQ(seg_a.inspected_mapping_lock_id(), static_cast<uint64_t>(low_key));
  EXPECT_EQ(seg_b.inspected_mapping_lock_id(), static_cast<uint64_t>(low_key));

  PausedXsiOpen held(id_a);
  XsiSegment aliased(id_b);
  auto entered = held.entered.get_future();
  std::thread worker([&] { held.InitOnly(128); });
  const auto status = entered.wait_for(std::chrono::seconds(2));
  WritableBlock wb;
  const bool acquired = aliased.TryAcquireBlockToWrite(128, &wb, 0);
  held.resume.set_value();
  worker.join();
  EXPECT_EQ(status, std::future_status::ready);
  EXPECT_FALSE(acquired);
  if (acquired) {
    aliased.ReleaseWrittenBlock(wb);
  }
}

TEST(PosixSegmentTest, ZeroTimeoutScansThroughLastFreeBlock) {
  const uint64_t id = 942000ULL + getpid();
  ScopedShmUnlink cleanup(id);
  PosixSegment writer(id);
  ASSERT_TRUE(writer.InitOnly(128));
  const auto n = writer.block_num();
  ASSERT_GT(n, 1u);
  for (uint64_t i = 0; i + 1 < n; ++i) {
    ASSERT_TRUE(writer.LockBlockForReadByIndex(i));
  }
  WritableBlock wb, full;
  ASSERT_TRUE(writer.TryAcquireBlockToWrite(128, &wb, 0));
  EXPECT_EQ(wb.index, n - 1);
  EXPECT_FALSE(writer.TryAcquireBlockToWrite(128, &full, 0));
  writer.ReleaseWrittenBlock(wb);
  for (uint64_t i = 0; i + 1 < n; ++i) {
    EXPECT_TRUE(writer.ReleaseBlockForReadByIndex(i));
  }
}

TEST(PosixSegmentTest, ConcurrentGrowthSharesOneMapping) {
  const uint64_t id = 940000ULL + getpid();
  ScopedShmUnlink cleanup(id);
  PosixSegment a(id), b(id);
  ASSERT_TRUE(a.InitOnly(256));
  ASSERT_TRUE(b.InitOnly(256));
  std::barrier start(2);
  WritableBlock x, y;
  auto grow = [&](PosixSegment& segment, WritableBlock& block) {
    start.arrive_and_wait();
    if (!segment.AcquireBlockToWrite(65536, &block)) return;
    segment.ReleaseWrittenBlock(block);
  };
  std::thread worker(grow, std::ref(a), std::ref(x));
  grow(b, y);
  worker.join();
  ASSERT_TRUE(x.mapping);
  ASSERT_TRUE(y.mapping);
  // Both writers must share the same sequence counter and see each other.
  EXPECT_NE(x.index, y.index);
  ReadableBlock read;
  read.index = y.index;
  read.expected_generation = y.generation;
  ASSERT_TRUE(a.AcquireBlockToRead(&read));
  a.ReleaseReadBlock(read);
}

TEST(PosixSegmentTest, MixedPayloadGrowsBeforeClaimingArena) {
  const uint64_t id = 950000ULL + getpid();
  ScopedShmUnlink cleanup(id);
  PosixSegment writer(id), reader(id);
  ASSERT_TRUE(writer.InitOnly(256));
  ASSERT_TRUE(reader.InitOnly(256));
  WritableBlock normal, arena;
  ASSERT_TRUE(writer.AcquireMixedBlocksToWrite(65536, 1024, &normal, &arena));
  EXPECT_EQ(normal.mapping, arena.mapping);
  writer.ReleaseWrittenBlock(normal);
  writer.ReleaseArenaWrittenBlock(arena);
  ReadableBlock read;
  read.index = arena.index;
  read.expected_generation = arena.generation;
  ASSERT_TRUE(reader.AcquireArenaBlockToRead(&read));
  reader.ReleaseArenaReadBlock(read);
  read.index = normal.index;
  read.expected_generation = normal.generation;
  ASSERT_TRUE(reader.AcquireBlockToRead(&read));
  reader.ReleaseReadBlock(read);
}

TEST(PosixSegmentTest, RemapKeepsInFlightLoanValidAndRevalidatesBlockIndex) {
  const uint64_t ch_id = 930000ULL + static_cast<uint64_t>(getpid());
  ScopedShmUnlink cleanup(ch_id);
  PosixSegment writer(ch_id);
  PosixSegment reader(ch_id);

  // Start in 16 KiB tier (512 blocks).
  WritableBlock wb_seed;
  ASSERT_TRUE(writer.AcquireBlockToWrite(256, &wb_seed));
  ASSERT_EQ(writer.block_num(), 512u);
  const char read_sentinel[] = "in_flight_readable_block_alive";
  std::memcpy(wb_seed.buf, read_sentinel, sizeof(read_sentinel));
  wb_seed.block->set_msg_size(sizeof(read_sentinel));
  writer.ReleaseWrittenBlock(wb_seed);

  // Reader acquires an in-flight ReadableBlock on the old 512-block mapping.
  ReadableBlock rb_inflight;
  rb_inflight.index = wb_seed.index;
  ASSERT_TRUE(reader.AcquireBlockToRead(&rb_inflight));
  ASSERT_STREQ(reinterpret_cast<const char*>(rb_inflight.buf), read_sentinel);

  // Writer also holds an in-flight WritableBlock on the old 512-block mapping.
  WritableBlock wb_old;
  ASSERT_TRUE(writer.AcquireBlockToWrite(256, &wb_old));
  const char write_sentinel[] = "in_flight_old_mapping_alive";
  std::memcpy(wb_old.buf, write_sentinel, sizeof(write_sentinel));

  // Trigger Recreate() to 8 MiB tier (32 blocks) while BOTH wb_old and
  // rb_inflight are STILL in-flight!
  WritableBlock wb_new;
  ASSERT_TRUE(writer.AcquireBlockToWrite(2ULL * 1024ULL * 1024ULL, &wb_new));
  EXPECT_EQ(writer.block_num(), 32u);
  const char new_payload[] = "post_remap_8m_tier_payload";
  std::memcpy(wb_new.buf, new_payload, sizeof(new_payload));
  wb_new.block->set_msg_size(sizeof(new_payload));
  const uint32_t new_idx = wb_new.index;
  const uint64_t new_gen = wb_new.generation;

  // Both old in-flight blocks MUST remain validly mapped and releasable.
  EXPECT_STREQ(reinterpret_cast<const char*>(wb_old.buf), write_sentinel);
  writer.ReleaseWrittenBlock(wb_old);
  writer.ReleaseWrittenBlock(wb_new);

  // Reader tries old out-of-range index 100 -> triggers Remap() to 32 blocks
  // and safely rejects index 100, while rb_inflight STILL stays valid!
  ReadableBlock rb_oob;
  rb_oob.index = 100;
  EXPECT_FALSE(reader.AcquireBlockToRead(&rb_oob));
  EXPECT_EQ(reader.block_num(), 32u);

  EXPECT_STREQ(reinterpret_cast<const char*>(rb_inflight.buf), read_sentinel);
  reader.ReleaseReadBlock(rb_inflight);

  // Reader can now read the new 8 MiB tier block cleanly with generation check.
  ReadableBlock rb_new;
  rb_new.index = new_idx;
  rb_new.expected_generation = new_gen;
  ASSERT_TRUE(reader.AcquireBlockToRead(&rb_new));
  EXPECT_STREQ(reinterpret_cast<const char*>(rb_new.buf), new_payload);
  reader.ReleaseReadBlock(rb_new);
}

TEST(PosixSegmentTest, GroupAccessModes) {
  const uint64_t base = 960000ULL + static_cast<uint64_t>(getpid());
  struct Case {
    uint64_t id;
    const char* env;
    mode_t mode;
  };
  const Case cases[] = {{base, nullptr, 0644},
                        {base + 1, "true", 0644},
                        {base + 2, "1", 0660}};
  for (const auto& c : cases) {
    const std::string name = "/cyber_shm_" + std::to_string(c.id);
    if (ShmFilePathMode(name) != 0) {
      GTEST_SKIP() << "shm name collision";
    }
    ScopedEnvVar env("CYBER_SHM_GROUP_ACCESS", c.env);
    ScopedUmask mask(022);
    PosixSegment seg(c.id);
    ASSERT_TRUE(seg.InitOnly(128));
    ExpectShmMode(name, c.mode);
    if (c.env == nullptr) {
      ScopedEnvVar enabled("CYBER_SHM_GROUP_ACCESS", "1");
      PosixSegment reader(c.id);
      ASSERT_TRUE(reader.InitOnly(128));
      ExpectShmMode(name, 0644);
    }
  }
}

TEST(PosixSegmentTest, GroupAccessMappingLockMode) {
  const uint64_t id = 960100ULL + static_cast<uint64_t>(getpid());
  const std::string lock_name = "/cyber_map_lock_" + std::to_string(id);
  if (ShmFilePathMode(lock_name) != 0) {
    GTEST_SKIP() << "stale MappingLock name collision";
  }
  struct PausedOpen : PosixSegment {
    using PosixSegment::PosixSegment;
    std::promise<void> entered, resume;
    bool OpenOrCreate() override {
      entered.set_value();
      EXPECT_EQ(resume.get_future().wait_for(std::chrono::seconds(5)),
                std::future_status::ready);
      return false;
    }
  };
  auto check = [&](const char* env_value, mode_t expected) {
    ScopedEnvVar env("CYBER_SHM_GROUP_ACCESS", env_value);
    ScopedUmask mask(022);
    PausedOpen held(id);
    auto entered = held.entered.get_future();
    std::thread worker([&] { held.InitOnly(128); });
    const auto status = entered.wait_for(std::chrono::seconds(2));
    const mode_t observed =
        status == std::future_status::ready ? ShmFilePathMode(lock_name) : 0;
    held.resume.set_value();
    worker.join();
    EXPECT_EQ(status, std::future_status::ready);
    EXPECT_EQ(observed, expected);
  };
  check(nullptr, 0600);
  check("1", 0660);
}

TEST(FutexNotifierTest, GroupAccessModes) {
  const pid_t pid = getpid();
  struct Case {
    std::string name;
    const char* env;
    mode_t mode;
  };
  const Case cases[] = {
      {"/cyber_futex_group_mode_a_" + std::to_string(pid), nullptr, 0644},
      {"/cyber_futex_group_mode_b_" + std::to_string(pid), "1", 0660}};
  for (const auto& c : cases) {
    if (ShmFilePathMode(c.name) != 0) GTEST_SKIP() << "shm name collision";
    ScopedEnvVar env("CYBER_SHM_GROUP_ACCESS", c.env);
    ScopedUmask mask(022);
    ScopedShmUnlinkOnce cleanup(c.name);
    FutexNotifier notifier(c.name);
    ASSERT_TRUE(notifier.ok());
    cleanup.Arm();
    ExpectShmMode(c.name, c.mode);
    notifier.Shutdown();
  }
}

TEST(XsiSegmentTest, GroupAccessMode) {
  if (!SysVShmAvailable()) GTEST_SKIP() << "SysV shared memory unavailable";
  const uint64_t id = 0x004C0000ULL + (getpid() & 0xFFFF);
  const key_t key = static_cast<key_t>(id);
  if (XsiKeyInUse(key)) GTEST_SKIP() << "SysV key collision";
  ScopedEnvVar env("CYBER_SHM_GROUP_ACCESS", "1");
  ScopedUmask mask(022);
  XsiSegment seg(id);
  WritableBlock wb;
  ASSERT_TRUE(seg.AcquireBlockToWrite(256, &wb));
  const int shmid = ::shmget(key, 0, 0);
  ASSERT_NE(shmid, -1);
  struct shmid_ds ds {};
  ASSERT_EQ(::shmctl(shmid, IPC_STAT, &ds), 0);
  EXPECT_EQ(ds.shm_perm.mode & 0777, 0660);
  EXPECT_EQ(ds.shm_perm.gid, getegid());
  seg.ReleaseWrittenBlock(wb);
}

TEST(PosixSegmentTest, RecreateFailureKeepsOldMappingUsable) {
  const uint64_t id = 961000ULL + static_cast<uint64_t>(getpid());
  if (ShmFilePathMode("/cyber_shm_" + std::to_string(id)) != 0) {
    GTEST_SKIP() << "shm name collision";
  }
  ExpectRecreateFailureKeepsOldMapping<PosixSegment>(id);
}

TEST(XsiSegmentTest, RecreateFailureKeepsOldMappingUsable) {
  if (!SysVShmAvailable()) GTEST_SKIP() << "SysV shared memory unavailable";
  const uint64_t id = 0x004D0000ULL + (getpid() & 0xFFFF);
  if (XsiKeyInUse(static_cast<key_t>(id))) {
    GTEST_SKIP() << "SysV key collision";
  }
  ExpectRecreateFailureKeepsOldMapping<XsiSegment>(id);
}

TEST(PosixSegmentTest, RecreateToleratesMissingSegmentName) {
  const uint64_t id = 962000ULL + static_cast<uint64_t>(getpid());
  const std::string name = "/cyber_shm_" + std::to_string(id);
  if (ShmFilePathMode(name) != 0) GTEST_SKIP() << "shm name collision";
  PosixSegment seg(id);
  ASSERT_TRUE(seg.InitOnly(256));
  ASSERT_EQ(::shm_unlink(name.c_str()), 0);
  WritableBlock wb;
  ASSERT_TRUE(seg.AcquireBlockToWrite(65536, &wb));
  seg.ReleaseWrittenBlock(wb);
}

TEST(PosixSegmentTest, GroupAccessCrossUidRecreateFailure) {
  const uint64_t id = 970000ULL + static_cast<uint64_t>(getpid());
  if (ShmFilePathMode("/cyber_shm_" + std::to_string(id)) != 0) {
    GTEST_SKIP() << "shm name collision";
  }
  ExpectCrossUidRecreateFailure<PosixSegment>(id);
}

TEST(XsiSegmentTest, GroupAccessCrossUidRecreateFailure) {
  if (!SysVShmAvailable()) GTEST_SKIP() << "SysV shared memory unavailable";
  const uint64_t id = 0x004E0000ULL + (getpid() & 0xFFFF);
  if (XsiKeyInUse(static_cast<key_t>(id))) {
    GTEST_SKIP() << "SysV key collision";
  }
  ExpectCrossUidRecreateFailure<XsiSegment>(id);
}

TEST(FutexNotifierTest, GroupAccessCrossUidNotifyListen) {
  if (geteuid() != 0) GTEST_SKIP() << "requires root to switch uid";
  const std::string shm_name =
      "/cyber_futex_group_cross_" + std::to_string(getpid());
  if (ShmFilePathMode(shm_name) != 0) GTEST_SKIP() << "shm name collision";
  ScopedEnvVar env("CYBER_SHM_GROUP_ACCESS", "1");
  ScopedUmask mask(022);
  ScopedShmUnlinkOnce cleanup(shm_name);
  FutexNotifier notifier(shm_name);
  ASSERT_TRUE(notifier.ok());
  cleanup.Arm();
  ExpectShmMode(shm_name, 0660);

  pid_t child = fork();
  ASSERT_GE(child, 0);
  if (child == 0) {
    if (setuid(65534) != 0) _exit(kChildSkip);
    bool ok = false;
    {
      FutexNotifier peer(shm_name);
      ok = peer.ok() && peer.Notify(ReadableInfo(1, 77, 1234ULL));
    }
    _exit(ok ? kChildOk : kChildOpenFailed);
  }
  const int code = WaitChildExit(child);
  if (code == kChildSkip) GTEST_SKIP() << "setuid unavailable";
  EXPECT_EQ(code, kChildOk);

  ReadableInfo info;
  ASSERT_TRUE(notifier.Listen(500, &info));
  EXPECT_EQ(info.block_index(), 77);
  EXPECT_EQ(info.channel_id(), 1234ULL);
  notifier.Shutdown();
}

TEST(FutexNotifierTest, ListenForChannelIsolatesCrossChannelTraffic) {
  const std::string shm_name =
      "/cyber_futex_shard_iso_" + std::to_string(getpid());
  ::shm_unlink(shm_name.c_str());

  FutexNotifier producer(shm_name);
  FutexNotifier consumer_a(shm_name);
  FutexNotifier consumer_b(shm_name);
  ASSERT_TRUE(producer.ok());
  ASSERT_TRUE(consumer_a.ok());
  ASSERT_TRUE(consumer_b.ok());

  constexpr uint64_t kChA = 1001ULL;
  uint64_t ch_b = 2002ULL;
  while (FutexNotifier::ShardIndex(ch_b) == FutexNotifier::ShardIndex(kChA)) {
    ++ch_b;
  }

  std::atomic<bool> a_woke_early{false};
  std::atomic<bool> a_received{false};
  std::atomic<int> a_block_index{-1};
  std::atomic<bool> a_started{false};

  std::thread thread_a([&]() {
    a_started.store(true, std::memory_order_release);
    ReadableInfo info;
    if (consumer_a.ListenForChannel(kChA, 500, 0, &info)) {
      a_block_index.store(info.block_index(), std::memory_order_release);
      a_received.store(true, std::memory_order_release);
    }
  });

  while (!a_started.load(std::memory_order_acquire)) {
    std::this_thread::yield();
  }
  std::this_thread::sleep_for(std::chrono::milliseconds(15));

  // Flood channel B on a different shard; consumer_a must remain parked.
  for (int i = 0; i < 32; ++i) {
    ASSERT_TRUE(producer.Notify(ReadableInfo(1, i, ch_b)));
  }
  std::this_thread::sleep_for(std::chrono::milliseconds(20));
  if (a_received.load(std::memory_order_acquire)) {
    a_woke_early.store(true, std::memory_order_release);
  }

  // Consumer B should immediately drain channel B's latest notification.
  ReadableInfo info_b;
  ASSERT_TRUE(consumer_b.ListenForChannel(ch_b, 200, 0, &info_b));
  EXPECT_EQ(info_b.channel_id(), ch_b);

  // Now notify channel A; consumer_a must wake and receive it promptly.
  ASSERT_TRUE(producer.Notify(ReadableInfo(1, 314, kChA)));
  thread_a.join();

  EXPECT_FALSE(a_woke_early.load(std::memory_order_acquire));
  EXPECT_TRUE(a_received.load(std::memory_order_acquire));
  EXPECT_EQ(a_block_index.load(std::memory_order_acquire), 314);

  producer.Shutdown();
  consumer_a.Shutdown();
  consumer_b.Shutdown();
  ::shm_unlink(shm_name.c_str());
}

TEST(FutexNotifierTest, OnlyDropsOverwrittenSlotsBeforeFiltering) {
  constexpr int n = FutexNotifier::kBufLength;
  constexpr uint64_t control = 1234;
  for (const char* protocol : {"3", "4"}) {
    ScopedEnvVar version("CYBER_FUTEX_NOTIFIER_VERSION", protocol);
    for (bool collide : {false, true}) {
      uint64_t background = control + 1;
      while ((FutexNotifier::ShardIndex(background) ==
              FutexNotifier::ShardIndex(control)) != collide) {
        ++background;
      }
      for (int count : {n - 1, n, n + 1, 2 * n, 3 * n + 7}) {
        SCOPED_TRACE(::testing::Message() << "v" << protocol << " count="
                                         << count << " collide=" << collide);
        const auto name = "/cyber_ring_boundary_" + std::to_string(getpid());
        ScopedShmUnlinkOnce cleanup(name);
        FutexNotifier tx(name), rx(name), global(name);
        ASSERT_TRUE(tx.ok() && rx.ok() && global.ok());
        cleanup.Arm();
        int first = count > n ? count - n : 0;
        for (int i = 0; i < count; ++i) {
          const bool ctrl = i == first - 1 || i == first || i == count - 2;
          ASSERT_TRUE(tx.Notify(ReadableInfo(1, i, ctrl ? control : background,
                                             -1, 100 + i)));
        }
        const auto events = count > n ? 1u : 0u;
        ReadableInfo got;
        ASSERT_TRUE(global.Listen(0, &got));
        EXPECT_EQ(got.block_index(), first);
        EXPECT_EQ(global.overwritten_slots(), static_cast<uint64_t>(first));
        EXPECT_EQ(global.overflow_events(), events);
        EXPECT_EQ(rx.overflow_events(), 0u);  // This cursor has not moved yet.
        for (int i : {first, count - 2}) {
          ASSERT_TRUE(rx.ListenForChannel(control, 0, 0, &got));
          EXPECT_EQ(got.block_index(), i);
          EXPECT_EQ(got.block_generation(), 100u + i);
        }
        EXPECT_FALSE(rx.ListenForChannel(control, 0, 0, &got));
        EXPECT_EQ(rx.overwritten_slots(), static_cast<uint64_t>(first));
        EXPECT_EQ(rx.overflow_events(), events);
        EXPECT_EQ(rx.incomplete_slots(), 0u);
      }
    }
  }
}

// Seed positions that would otherwise take billions of ring laps to reach.
static std::shared_ptr<FutexNotifier::Indicator> MapV4Ring(
    const std::string& name) {
  using Ring = FutexNotifier::Indicator;
  const int fd = shm_open(name.c_str(), O_RDWR, 0);
  if (fd < 0) return {};
  void* ptr = mmap(nullptr, sizeof(Ring), PROT_READ | PROT_WRITE,
                   MAP_SHARED, fd, 0);
  close(fd);
  if (ptr == MAP_FAILED) return {};
  return {static_cast<Ring*>(ptr), [](Ring* p) { munmap(p, sizeof(Ring)); }};
}

TEST(FutexNotifierTest, ShutdownWakesParkedGlobalAndChannelReaders) {
  using namespace std::chrono_literals;
  ScopedEnvVar version("CYBER_FUTEX_NOTIFIER_VERSION", "4");
  const auto name = "/cyber_ring_shutdown_" + std::to_string(getpid());
  ScopedShmUnlinkOnce cleanup(name);
  FutexNotifier rx(name);
  ASSERT_TRUE(rx.ok());
  cleanup.Arm();
  auto ring = MapV4Ring(name);
  ASSERT_TRUE(ring);
  auto wait = [&](uint64_t channel) {
    ReadableInfo info;
    return rx.ListenForChannel(channel, 3000, 0, &info);
  };
  auto global = std::async(std::launch::async, wait, 0);
  auto local = std::async(std::launch::async, wait, 11);
  auto& shard = ring->shards[FutexNotifier::ShardIndex(11)];
  const auto end = std::chrono::steady_clock::now() + 1s;
  while ((!ring->global_waiters.load() || !shard.waiters.load()) &&
         std::chrono::steady_clock::now() < end) {
    std::this_thread::yield();
  }
  EXPECT_EQ(ring->global_waiters.load(), 1u);
  EXPECT_EQ(shard.waiters.load(), 1u);
  const auto start = std::chrono::steady_clock::now();
  rx.Shutdown();
  EXPECT_LT(std::chrono::steady_clock::now() - start, 1s);
  EXPECT_FALSE(global.get());
  EXPECT_FALSE(local.get());
  EXPECT_EQ(rx.listen_timeouts(), 0u);
  EXPECT_EQ(shard.waiters.load(), 0u);
  EXPECT_EQ(ring->global_waiters.load(), 0u);
  EXPECT_FALSE(rx.Notify(ReadableInfo(7, 1, 11)));
}

TEST(FutexNotifierTest, CounterWrapRetainsOldestAndPublishedVersionZero) {
  ScopedEnvVar version("CYBER_FUTEX_NOTIFIER_VERSION", "4");
  const auto name = "/cyber_ring_wrap_" + std::to_string(getpid());
  ScopedShmUnlinkOnce cleanup(name);
  FutexNotifier tx(name);
  ASSERT_TRUE(tx.ok());
  cleanup.Arm();
  auto ring = MapV4Ring(name);
  ASSERT_TRUE(ring);
  constexpr int n = FutexNotifier::kBufLength;
  ring->next_seq.store(UINT64_MAX - n + 1);
  FutexNotifier rx(name);
  ASSERT_TRUE(rx.ok());
  for (int i = 0; i < n + 2; ++i) {
    const bool control = i == 0 || i == 2 || i == n - 1 || i == n;
    ASSERT_TRUE(tx.Notify(ReadableInfo(7, i, control ? 18 : 19)));
  }
  ASSERT_EQ(ring->next_seq.load(), 2u);
  ASSERT_EQ(ring->slots[n - 1].seq.load(), 0u);
  ReadableInfo got;
  for (int i : {2, n - 1, n}) {
    ASSERT_TRUE(rx.ListenForChannel(18, 0, 0, &got));
    EXPECT_EQ(got.block_index(), i);
  }
  EXPECT_FALSE(rx.ListenForChannel(18, 0, 0, &got));
  EXPECT_EQ(rx.overwritten_slots(), 2u);
  EXPECT_EQ(rx.overflow_events(), 1u);
  EXPECT_EQ(rx.incomplete_slots(), 0u);
}

TEST(FutexNotifierTest, UncommittedSlotAtVersionWrapRecoversOnce) {
  ScopedEnvVar version("CYBER_FUTEX_NOTIFIER_VERSION", "4");
  const auto name = "/cyber_ring_pending_" + std::to_string(getpid());
  ScopedShmUnlinkOnce cleanup(name);
  FutexNotifier tx(name);
  ASSERT_TRUE(tx.ok());
  cleanup.Arm();
  auto ring = MapV4Ring(name);
  ASSERT_TRUE(ring);
  constexpr uint64_t first = (1ULL << 63) - 1;
  constexpr uint64_t n = FutexNotifier::kBufLength;
  ring->next_seq.store(first);
  FutexNotifier rx(name), late(name);
  ASSERT_TRUE(rx.ok() && late.ok());
  auto& slot = ring->slots[first % n];
  // A writer may stall either before marking the slot odd or afterwards.
  slot.seq.store((first + 1 - n) * 2);
  ring->next_seq.fetch_add(1);
  ASSERT_TRUE(tx.Notify(ReadableInfo(7, 42, 18)));
  ReadableInfo got(9, 99, 88);
  EXPECT_FALSE(rx.ListenForChannel(18, 0, UINT32_MAX, &got));
  slot.seq.store(UINT64_MAX);
  EXPECT_FALSE(rx.ListenForChannel(18, 0, 0, &got));
  EXPECT_EQ(got.block_index(), 99);
  EXPECT_EQ(rx.incomplete_slots(), 0u);
  EXPECT_EQ(rx.listen_timeouts(), 0u);
  EXPECT_FALSE(rx.ListenForChannel(18, 2, UINT32_MAX, &got));
  EXPECT_EQ(rx.listen_timeouts(), 1u);
  EXPECT_EQ(rx.incomplete_slots(), 1u);
  EXPECT_EQ(rx.overflow_events(), 0u);
  EXPECT_EQ(rx.overwritten_slots(), 0u);
  ASSERT_TRUE(rx.ListenForChannel(18, 0, 0, &got));
  EXPECT_EQ(got.block_index(), 42);

  // A second cursor that only polled must still see a late commit.
  EXPECT_FALSE(late.Listen(0, &got));
  slot.channel_id.store(18);
  slot.block_index.store(41);
  slot.seq.store(0, std::memory_order_release);
  ASSERT_TRUE(late.Listen(0, &got));
  EXPECT_EQ(got.block_index(), 41);
  ASSERT_TRUE(late.Listen(0, &got));
  EXPECT_EQ(got.block_index(), 42);
  EXPECT_FALSE(rx.ListenForChannel(18, 0, 0, &got));
  EXPECT_EQ(late.incomplete_slots(), 0u);
  EXPECT_EQ(late.listen_timeouts(), 0u);
  EXPECT_EQ(rx.listen_timeouts(), 1u);
}

TEST(FutexNotifierTest, ConcurrentListenersClaimEachNotificationOnce) {
  const auto name = "/cyber_ring_claim_" + std::to_string(getpid());
  ScopedShmUnlinkOnce cleanup(name);
  FutexNotifier tx(name), rx(name);
  ASSERT_TRUE(tx.ok() && rx.ok());
  cleanup.Arm();
  constexpr int lost = 37;
  constexpr int count = FutexNotifier::kBufLength + lost;
  std::vector<std::atomic<int>> seen(count);
  for (int i = 0; i < count; ++i) {
    ASSERT_TRUE(tx.Notify(ReadableInfo(1, i, 17)));
  }
  std::barrier sync(4);
  auto drain = [&]() {
    sync.arrive_and_wait();
    ReadableInfo got;
    while (rx.ListenForChannel(17, 0, 0, &got)) {
      ASSERT_GE(got.block_index(), 0);
      ASSERT_LT(got.block_index(), count);
      ++seen[got.block_index()];
    }
  };
  std::thread a(drain), b(drain), c(drain);
  drain();
  a.join();
  b.join();
  c.join();
  for (int i = 0; i < count; ++i) {
    EXPECT_EQ(seen[i].load(), i < lost ? 0 : 1) << i;
  }
  EXPECT_EQ(rx.overwritten_slots(), lost);
  EXPECT_EQ(rx.overflow_events(), 1u);  // Only one listener won the cursor jump.
  EXPECT_EQ(rx.listen_timeouts(), 0u);
  EXPECT_EQ(rx.incomplete_slots(), 0u);
}

TEST(FutexNotifierTest, RetriesShareOnePollOrDeadline) {
  const auto name = "/cyber_ring_budget_" + std::to_string(getpid());
  ScopedShmUnlinkOnce cleanup(name);
  FutexNotifier tx(name), rx(name);
  ASSERT_TRUE(tx.ok() && rx.ok());
  cleanup.Arm();
  EXPECT_FALSE(rx.Listen(1, nullptr));
  EXPECT_EQ(rx.listen_timeouts(), 0u);
  ReadableInfo got;
  EXPECT_FALSE(rx.Listen(1, &got));
  EXPECT_EQ(rx.listen_timeouts(), 1u);

  FutexNotifier::ListenBudget poll(0, UINT32_MAX);
  for (uint32_t i = 1; i < FutexNotifier::kBufLength; ++i) {
    ASSERT_TRUE(tx.Notify(ReadableInfo(1, 0, 11)));
  }
  ASSERT_TRUE(tx.Notify(ReadableInfo(1, 1, 12)));
  ASSERT_TRUE(rx.ListenWithBudget(12, poll, &got));
  EXPECT_EQ(got.block_index(), 1);
  ASSERT_TRUE(tx.Notify(ReadableInfo(1, 2, 12)));
  EXPECT_FALSE(rx.ListenWithBudget(12, poll, &got));
  ASSERT_TRUE(rx.ListenForChannel(12, 0, 0, &got));
  EXPECT_EQ(got.block_index(), 2);
  EXPECT_EQ(rx.listen_timeouts(), 1u);

  FutexNotifier::ListenBudget timed(2, UINT32_MAX);
  const auto start = std::chrono::steady_clock::now();
  EXPECT_FALSE(rx.ListenWithBudget(12, timed, &got));
  EXPECT_GE(std::chrono::steady_clock::now() - start,
            std::chrono::milliseconds(2));
  EXPECT_EQ(rx.listen_timeouts(), 2u);
  ASSERT_TRUE(tx.Notify(ReadableInfo(1, 3, 12)));
  EXPECT_FALSE(rx.ListenWithBudget(12, timed, &got));
  EXPECT_EQ(rx.listen_timeouts(), 2u);
  ASSERT_TRUE(rx.ListenForChannel(12, 0, 0, &got));
  EXPECT_EQ(got.block_index(), 3);
}

TEST(FutexNotifierTest, UnrelatedTrafficDoesNotExtendListenDeadline) {
  const auto name = "/cyber_ring_timeout_" + std::to_string(getpid());
  ScopedShmUnlinkOnce cleanup(name);
  FutexNotifier tx(name), rx(name);
  ASSERT_TRUE(tx.ok() && rx.ok());
  cleanup.Arm();
  std::atomic<bool> done{false};
  std::thread producer([&] {
    const auto stop = std::chrono::steady_clock::now() + std::chrono::seconds(1);
    while (!done.load() && std::chrono::steady_clock::now() < stop) {
      tx.Notify(ReadableInfo(1, 2, 42));
    }
  });
  auto start = std::chrono::steady_clock::now();
  ReadableInfo got;
  EXPECT_FALSE(rx.ListenForChannel(43, 10, 0, &got));
  auto elapsed = std::chrono::steady_clock::now() - start;
  done.store(true);
  producer.join();
  EXPECT_EQ(rx.listen_timeouts(), 1u);
  EXPECT_LT(elapsed, std::chrono::milliseconds(500));
}

TEST(FutexNotifierTest, LegacyProtocolIsExplicitAndLayoutMismatchFailsClosed) {
  ScopedEnvVar defaults("CYBER_FUTEX_NOTIFIER_SHM", nullptr);
  const auto name = "/cyber_ring_protocol_" + std::to_string(getpid());
  ScopedShmUnlinkOnce cleanup(name);
  {
    ScopedEnvVar version("CYBER_FUTEX_NOTIFIER_VERSION", "3");
    EXPECT_EQ(FutexNotifier::DefaultShmName(), "/cyber_futex_notifier_v11_v3");
    FutexNotifier old(name);
    ASSERT_TRUE(old.ok());
    cleanup.Arm();
    EXPECT_EQ(old.protocol_version(), 3u);
    struct stat st {};
    ASSERT_EQ(stat(("/dev/shm" + name).c_str(), &st), 0);
    EXPECT_EQ(st.st_size, 196632);
    {
      ScopedEnvVar current("CYBER_FUTEX_NOTIFIER_VERSION", nullptr);
      EXPECT_EQ(FutexNotifier::DefaultShmName(), "/cyber_futex_notifier_v11_v4");
      FutexNotifier wrong(name);
      EXPECT_FALSE(wrong.ok());
    }
    FutexNotifier reader(name);
    ASSERT_TRUE(old.Notify(ReadableInfo(7, 88, 42, 9, 99, 100)));
    ReadableInfo got;
    ASSERT_TRUE(reader.ListenForChannel(42, 20, 0, &got));
    EXPECT_EQ(got.block_index(), 88);
    EXPECT_EQ(got.arena_block_generation(), 100u);
  }
  ScopedEnvVar invalid("CYBER_FUTEX_NOTIFIER_VERSION", "999");
  FutexNotifier rejected(name);
  EXPECT_FALSE(rejected.ok());
}

TEST(FutexNotifierTest, PerChannelCursorsDoNotDiscardOtherChannels) {
  const std::string shm_name =
      "/cyber_futex_per_ch_cur_" + std::to_string(getpid());
  ::shm_unlink(shm_name.c_str());

  FutexNotifier producer(shm_name);
  FutexNotifier shared_consumer(shm_name);
  ASSERT_TRUE(producer.ok());
  ASSERT_TRUE(shared_consumer.ok());

  constexpr uint64_t kChA = 5001ULL;
  constexpr uint64_t kChB = 5002ULL;
  ASSERT_TRUE(producer.Notify(ReadableInfo(1, 10, kChB)));
  ASSERT_TRUE(producer.Notify(ReadableInfo(1, 11, kChA)));
  ASSERT_TRUE(producer.Notify(ReadableInfo(1, 12, kChB)));
  ASSERT_TRUE(producer.Notify(ReadableInfo(1, 13, kChA)));

  // Drain channel A first on the shared consumer; channel B notifications
  // must NOT be discarded by channel A's cursor.
  ReadableInfo info;
  ASSERT_TRUE(shared_consumer.ListenForChannel(kChA, 200, 0, &info));
  EXPECT_EQ(info.channel_id(), kChA);
  EXPECT_EQ(info.block_index(), 11);
  ASSERT_TRUE(shared_consumer.ListenForChannel(kChA, 200, 0, &info));
  EXPECT_EQ(info.channel_id(), kChA);
  EXPECT_EQ(info.block_index(), 13);

  // Now drain channel B on the SAME FutexNotifier instance.
  ASSERT_TRUE(shared_consumer.ListenForChannel(kChB, 200, 0, &info));
  EXPECT_EQ(info.channel_id(), kChB);
  EXPECT_EQ(info.block_index(), 10);
  ASSERT_TRUE(shared_consumer.ListenForChannel(kChB, 200, 0, &info));
  EXPECT_EQ(info.channel_id(), kChB);
  EXPECT_EQ(info.block_index(), 12);
  EXPECT_EQ(shared_consumer.listen_timeouts(), 0u);

  producer.Shutdown();
  shared_consumer.Shutdown();
  ::shm_unlink(shm_name.c_str());
}


TEST(BlockRecoveryTest, TryLockForReadFastSkipsRecoveryAndO1Release) {
  Block block;
  // Dead writer PID: TryLockForReadFast() must fail fast without /proc recovery
  // (leaving writer_pid intact), whereas TryLockForRead(true) recovers it.
  block.SimulateDeadWriterLockForTest(999999);
  EXPECT_FALSE(block.TryLockForReadFast());
  EXPECT_EQ(block.writer_pid(), 999999);

  EXPECT_FALSE(block.TryLockForRead(true));
  EXPECT_EQ(block.writer_pid(), 0);

  // Verify O(1) TLS slot-hint cache + fallback beyond 8 nested read locks.
  for (uint32_t i = 0; i < 16; ++i) {
    ASSERT_TRUE(block.TryLockForReadFast());
  }
  for (uint32_t i = 0; i < 16; ++i) {
    block.ReleaseReadLock();
  }
  ASSERT_TRUE(block.TryLockForWriteFast());
  block.ReleaseWriteLock();
}

TEST(FutexNotifierTest, IndicatorHeaderCacheLineIsolated) {
  EXPECT_EQ(offsetof(FutexNotifier::Indicator, magic), 0u);
  EXPECT_EQ(offsetof(FutexNotifier::Indicator, futex_word) % 64u, 0u);
  EXPECT_EQ(offsetof(FutexNotifier::Indicator, next_seq) % 64u, 0u);
  EXPECT_EQ(offsetof(FutexNotifier::Indicator, shards) % 64u, 0u);
  EXPECT_NE(offsetof(FutexNotifier::Indicator, next_seq),
            offsetof(FutexNotifier::Indicator, futex_word));
}

}  // namespace transport
}  // namespace cyber
}  // namespace apollo
