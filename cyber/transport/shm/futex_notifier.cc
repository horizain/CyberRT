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

#include "cyber/transport/shm/futex_notifier.h"

#include <fcntl.h>
#include <linux/futex.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include <cerrno>
#include <climits>
#include <cstdlib>
#include <cstring>
#include <thread>

#include "cyber/common/log.h"

namespace apollo {
namespace cyber {
namespace transport {

namespace {

int FutexWait(std::atomic<uint32_t>* addr, uint32_t expected,
              const struct timespec* timeout) {
  return static_cast<int>(
      syscall(SYS_futex, reinterpret_cast<uint32_t*>(addr), FUTEX_WAIT,
              expected, timeout, nullptr, 0));
}

int FutexWakeAll(std::atomic<uint32_t>* addr) {
  return static_cast<int>(
      syscall(SYS_futex, reinterpret_cast<uint32_t*>(addr), FUTEX_WAKE,
              INT_MAX, nullptr, nullptr, 0));
}

uint64_t NowMonotonicNs() {
  struct timespec ts {};
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL +
         static_cast<uint64_t>(ts.tv_nsec);
}

std::string DefaultShmName() {
  const char* env_name = std::getenv("CYBER_FUTEX_NOTIFIER_SHM");
  if (env_name != nullptr && env_name[0] != '\0') {
    if (env_name[0] == '/') {
      return std::string(env_name);
    }
    return "/" + std::string(env_name);
  }
  return "/cyber_futex_notifier_v11";
}

}  // namespace

FutexNotifier::FutexNotifier() : FutexNotifier(DefaultShmName()) {}

FutexNotifier::FutexNotifier(const std::string& shm_name)
    : shm_name_(shm_name), shm_size_(sizeof(Indicator)) {
  if (shm_name_.empty() || shm_name_[0] != '/') {
    shm_name_ = "/" + shm_name_;
  }
  if (!Init()) {
    AERROR << "fail to init futex notifier on " << shm_name_;
    is_shutdown_.store(true, std::memory_order_release);
    return;
  }
  next_seq_ = indicator_->next_seq.load(std::memory_order_acquire);
  ADEBUG << "futex notifier initialized on " << shm_name_
         << ", next_seq=" << next_seq_;
}

FutexNotifier::~FutexNotifier() { Shutdown(); }

void FutexNotifier::Shutdown() {
  if (is_shutdown_.exchange(true, std::memory_order_acq_rel)) {
    return;
  }

  if (indicator_ != nullptr) {
    indicator_->futex_word.fetch_add(1, std::memory_order_release);
    FutexWakeAll(&indicator_->futex_word);
  }

  // Wait briefly for any active Listen() calls to unwind before unmapping.
  for (int i = 0; i < 200 && active_listeners_.load(std::memory_order_acquire) > 0;
       ++i) {
    if (indicator_ != nullptr) {
      FutexWakeAll(&indicator_->futex_word);
    }
    std::this_thread::sleep_for(std::chrono::microseconds(500));
  }

  Reset();
}

bool FutexNotifier::Notify(const ReadableInfo& info) {
  if (is_shutdown_.load(std::memory_order_acquire) || indicator_ == nullptr) {
    ADEBUG << "futex notifier is shutdown.";
    return false;
  }

  const uint64_t seq = indicator_->next_seq.fetch_add(1, std::memory_order_acq_rel);
  const uint64_t idx = seq % kBufLength;
  Slot& slot = indicator_->slots[idx];

  // Mark slot as in-progress by storing 0? Better: write payload then publish
  // 1-based seq with release semantics; readers double-check seq before & after.
  slot.host_id = info.host_id();
  slot.block_index = info.block_index();
  slot.arena_block_index = info.arena_block_index();
  slot.channel_id = info.channel_id();
  slot.seq.store(seq + 1, std::memory_order_release);

  indicator_->futex_word.fetch_add(1, std::memory_order_release);
  FutexWakeAll(&indicator_->futex_word);
  return true;
}

bool FutexNotifier::Listen(int timeout_ms, ReadableInfo* info) {
  if (info == nullptr) {
    AERROR << "info nullptr.";
    return false;
  }

  if (is_shutdown_.load(std::memory_order_acquire) || indicator_ == nullptr) {
    ADEBUG << "futex notifier is shutdown.";
    return false;
  }

  active_listeners_.fetch_add(1, std::memory_order_acq_rel);
  struct ListenerGuard {
    std::atomic<uint32_t>* counter;
    ~ListenerGuard() { counter->fetch_sub(1, std::memory_order_acq_rel); }
  } guard{&active_listeners_};

  const uint64_t deadline_ns =
      timeout_ms > 0
          ? NowMonotonicNs() + static_cast<uint64_t>(timeout_ms) * 1000000ULL
          : 0;

  while (!is_shutdown_.load(std::memory_order_acquire)) {
    // Capture futex word BEFORE checking ring buffer to avoid lost wakeups.
    const uint32_t observed_futex =
        indicator_->futex_word.load(std::memory_order_acquire);
    const uint64_t seq = indicator_->next_seq.load(std::memory_order_acquire);

    if (seq > next_seq_) {
      // If reader fell behind by more than ring buffer length, resync.
      if (seq - next_seq_ >= kBufLength) {
        next_seq_ = seq - 1;
      }

      const uint64_t idx = next_seq_ % kBufLength;
      const Slot& slot = indicator_->slots[idx];
      const uint64_t slot_seq_before = slot.seq.load(std::memory_order_acquire);

      if (slot_seq_before >= next_seq_ + 1) {
        const uint64_t host_id = slot.host_id;
        const int32_t block_index = slot.block_index;
        const int32_t arena_block_index = slot.arena_block_index;
        const uint64_t channel_id = slot.channel_id;
        std::atomic_thread_fence(std::memory_order_acquire);
        const uint64_t slot_seq_after = slot.seq.load(std::memory_order_acquire);

        if (slot_seq_before == slot_seq_after) {
          info->set_host_id(host_id);
          info->set_block_index(block_index);
          info->set_arena_block_index(arena_block_index);
          info->set_channel_id(channel_id);
          next_seq_ = slot_seq_after;
          return true;
        }
        // Slot was overwritten concurrently while reading; resync and retry.
        next_seq_ = slot_seq_after;
        continue;
      }

      // Writer reserved seq via fetch_add but hasn't published slot.seq yet.
      std::this_thread::yield();
      continue;
    }

    if (timeout_ms <= 0) {
      return false;
    }

    const uint64_t now_ns = NowMonotonicNs();
    if (now_ns >= deadline_ns) {
      return false;
    }
    const uint64_t remain_ns = deadline_ns - now_ns;
    struct timespec ts {};
    ts.tv_sec = static_cast<time_t>(remain_ns / 1000000000ULL);
    ts.tv_nsec = static_cast<long>(remain_ns % 1000000000ULL);

    const int rc = FutexWait(&indicator_->futex_word, observed_futex, &ts);
    if (rc == -1 && errno == ETIMEDOUT) {
      return false;
    }
  }

  return false;
}

bool FutexNotifier::Init() { return OpenOrCreate(); }

bool FutexNotifier::OpenOrCreate() {
  int fd = shm_open(shm_name_.c_str(), O_RDWR | O_CREAT | O_EXCL, 0644);
  if (fd < 0) {
    if (errno == EEXIST) {
      ADEBUG << "futex notifier shm already exists, opening: " << shm_name_;
      return OpenOnly();
    }
    AERROR << "create futex notifier shm failed: " << strerror(errno);
    return false;
  }

  if (ftruncate(fd, static_cast<off_t>(shm_size_)) < 0) {
    AERROR << "ftruncate futex notifier shm failed: " << strerror(errno);
    close(fd);
    shm_unlink(shm_name_.c_str());
    return false;
  }

  managed_shm_ =
      mmap(nullptr, shm_size_, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  close(fd);
  if (managed_shm_ == MAP_FAILED) {
    AERROR << "mmap futex notifier shm failed: " << strerror(errno);
    managed_shm_ = nullptr;
    shm_unlink(shm_name_.c_str());
    return false;
  }

  indicator_ = new (managed_shm_) Indicator();
  indicator_->version.store(kVersion, std::memory_order_relaxed);
  indicator_->magic.store(kMagic, std::memory_order_release);
  return true;
}

bool FutexNotifier::OpenOnly() {
  int fd = shm_open(shm_name_.c_str(), O_RDWR, 0644);
  if (fd < 0) {
    AERROR << "open futex notifier shm failed: " << strerror(errno);
    return false;
  }

  // Wait briefly if creator has not yet completed ftruncate().
  struct stat st {};
  for (int i = 0; i < 100; ++i) {
    if (fstat(fd, &st) == 0 && static_cast<size_t>(st.st_size) >= shm_size_) {
      break;
    }
    std::this_thread::sleep_for(std::chrono::microseconds(500));
  }

  if (static_cast<size_t>(st.st_size) < shm_size_) {
    // Stale or incompatible size from a prior version: recreate cleanly.
    AINFO << "futex notifier shm size mismatch (" << st.st_size << " < "
          << shm_size_ << "), recreating.";
    close(fd);
    shm_unlink(shm_name_.c_str());
    return OpenOrCreate();
  }

  managed_shm_ =
      mmap(nullptr, shm_size_, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  close(fd);
  if (managed_shm_ == MAP_FAILED) {
    AERROR << "mmap futex notifier shm failed: " << strerror(errno);
    managed_shm_ = nullptr;
    return false;
  }

  indicator_ = reinterpret_cast<Indicator*>(managed_shm_);

  // Wait briefly for creator to publish magic header.
  for (int i = 0; i < 100; ++i) {
    if (indicator_->magic.load(std::memory_order_acquire) == kMagic &&
        indicator_->version.load(std::memory_order_acquire) == kVersion) {
      return true;
    }
    std::this_thread::sleep_for(std::chrono::microseconds(500));
  }

  AERROR << "futex notifier magic/version mismatch on " << shm_name_;
  Reset();
  return false;
}

void FutexNotifier::Reset() {
  indicator_ = nullptr;
  if (managed_shm_ != nullptr) {
    munmap(managed_shm_, shm_size_);
    managed_shm_ = nullptr;
  }
}

}  // namespace transport
}  // namespace cyber
}  // namespace apollo
