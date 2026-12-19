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

#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstdlib>
#include <cstring>
#include <thread>

#include "cyber/common/log.h"
#include "cyber/transport/shm/shm_permissions.h"

namespace apollo {
namespace cyber {
namespace transport {

namespace {

#if defined(SYS_futex)
constexpr long kFutexSyscall = SYS_futex;
#elif defined(SYS_futex_time64)
constexpr long kFutexSyscall = SYS_futex_time64;
#endif

int FutexWait(std::atomic<uint32_t>* addr, uint32_t expected,
              const struct timespec* timeout) {
  return static_cast<int>(
      syscall(kFutexSyscall, reinterpret_cast<uint32_t*>(addr), FUTEX_WAIT,
              expected, timeout, nullptr, 0));
}

int FutexWakeAll(std::atomic<uint32_t>* addr) {
  return static_cast<int>(
      syscall(kFutexSyscall, reinterpret_cast<uint32_t*>(addr), FUTEX_WAKE,
              INT_MAX, nullptr, nullptr, 0));
}

inline void CpuRelax() {
#if defined(__aarch64__) || \
    (defined(__arm__) && (__ARM_ARCH >= 7 || defined(__ARM_ARCH_6K__) || \
                          defined(__ARM_ARCH_6ZK__) || defined(__ARM_ARCH_6T2__)))
  asm volatile("yield" ::: "memory");
#elif defined(__x86_64__) || defined(__i386__)
  asm volatile("pause" ::: "memory");
#else
  std::this_thread::yield();
#endif
}

uint64_t NowMonotonicNs() {
  struct timespec ts {};
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL +
         static_cast<uint64_t>(ts.tv_nsec);
}

struct OpGuard {
  std::atomic<uint32_t>* counter;
  ~OpGuard() { counter->fetch_sub(1, std::memory_order_acq_rel); }
};

struct WaiterGuard {
  std::atomic<uint32_t>* counter;
  explicit WaiterGuard(std::atomic<uint32_t>* c) : counter(c) {
    counter->fetch_add(1, std::memory_order_seq_cst);
  }
  ~WaiterGuard() { counter->fetch_sub(1, std::memory_order_acq_rel); }
};

}  // namespace

std::string FutexNotifier::DefaultShmName() {
  const char* env_name = std::getenv("CYBER_FUTEX_NOTIFIER_SHM");
  if (env_name != nullptr && env_name[0] != '\0') {
    if (env_name[0] == '/') {
      return std::string(env_name);
    }
    return "/" + std::string(env_name);
  }
  return "/cyber_futex_notifier_v11_v" + std::to_string(kVersion);
}

namespace {
std::atomic<uint64_t> g_futex_notifier_instance_id{1};

// Monotonically advance an atomic cursor to at least `target`.
inline void AdvanceCursorMax(std::atomic<uint64_t>* cursor,
                             uint64_t target) noexcept {
  uint64_t cur = cursor->load(std::memory_order_acquire);
  while (cur < target &&
         !cursor->compare_exchange_weak(cur, target, std::memory_order_acq_rel,
                                        std::memory_order_acquire)) {
  }
}
}  // namespace

FutexNotifier::FutexNotifier() : FutexNotifier(DefaultShmName()) {}

FutexNotifier::FutexNotifier(const std::string& shm_name)
    : shm_name_(shm_name),
      shm_size_(sizeof(Indicator)),
      instance_id_(
          g_futex_notifier_instance_id.fetch_add(1, std::memory_order_relaxed)) {
  if (shm_name_.empty() || shm_name_[0] != '/') {
    shm_name_ = "/" + shm_name_;
  }
  if (!Init()) {
    AERROR << "fail to init futex notifier on " << shm_name_;
    is_shutdown_.store(true, std::memory_order_release);
    return;
  }
  Indicator* ind = indicator_.load(std::memory_order_acquire);
  init_seq_ = ind->next_seq.load(std::memory_order_acquire);
  next_seq_.store(init_seq_, std::memory_order_release);
  ADEBUG << "futex notifier initialized on " << shm_name_
         << ", next_seq=" << init_seq_;
}

std::shared_ptr<std::atomic<uint64_t>> FutexNotifier::GetChannelCursor(
    uint64_t channel_id) {
  struct ThreadCache {
    uint64_t instance_id = 0;
    uint64_t channel_id = 0;
    std::shared_ptr<std::atomic<uint64_t>> cursor;
  };
  thread_local ThreadCache cache;
  if (cache.instance_id == instance_id_ && cache.channel_id == channel_id &&
      cache.cursor != nullptr) {
    return cache.cursor;
  }
  std::lock_guard<std::mutex> lk(channel_cursors_mtx_);
  auto& entry = channel_cursors_[channel_id];
  if (entry == nullptr) {
    entry = std::make_shared<std::atomic<uint64_t>>(init_seq_);
  }
  cache.instance_id = instance_id_;
  cache.channel_id = channel_id;
  cache.cursor = entry;
  return entry;
}

FutexNotifier::~FutexNotifier() { Shutdown(); }

void FutexNotifier::Shutdown() {
  if (is_shutdown_.exchange(true, std::memory_order_acq_rel)) {
    return;
  }

  Indicator* ind = indicator_.load(std::memory_order_acquire);
  auto wake_all_words = [ind]() {
    if (ind == nullptr) {
      return;
    }
    ind->futex_word.fetch_add(1, std::memory_order_seq_cst);
    FutexWakeAll(&ind->futex_word);
    for (uint32_t i = 0; i < kChannelShards; ++i) {
      ind->shards[i].futex_word.fetch_add(1, std::memory_order_seq_cst);
      if (ind->shards[i].waiters.load(std::memory_order_seq_cst) > 0) {
        FutexWakeAll(&ind->shards[i].futex_word);
      }
    }
  };
  wake_all_words();

  // Wait until all active Notify()/Listen() operations drain before unmapping.
  while (active_ops_.load(std::memory_order_acquire) > 0) {
    wake_all_words();
    std::this_thread::sleep_for(std::chrono::microseconds(200));
  }

  Reset();
}

bool FutexNotifier::Notify(const ReadableInfo& info) {
  active_ops_.fetch_add(1, std::memory_order_acq_rel);
  OpGuard guard{&active_ops_};

  if (is_shutdown_.load(std::memory_order_acquire)) {
    ADEBUG << "futex notifier is shutdown.";
    return false;
  }
  Indicator* ind = indicator_.load(std::memory_order_acquire);
  if (ind == nullptr) {
    return false;
  }

  const uint64_t seq = ind->next_seq.fetch_add(1, std::memory_order_acq_rel);
  const uint64_t idx = seq % kBufLength;
  Slot& slot = ind->slots[idx];

  // Odd seqlock version signals write-in-progress; release fence prevents
  // subsequent relaxed payload stores from hoisting above odd_ver on ARM64.
  const uint64_t odd_ver = (seq + 1) * 2 - 1;
  const uint64_t even_ver = (seq + 1) * 2;
  slot.seq.store(odd_ver, std::memory_order_relaxed);
  std::atomic_thread_fence(std::memory_order_release);
  slot.host_id.store(info.host_id(), std::memory_order_relaxed);
  slot.block_index.store(info.block_index(), std::memory_order_relaxed);
  slot.arena_block_index.store(info.arena_block_index(),
                               std::memory_order_relaxed);
  slot.channel_id.store(info.channel_id(), std::memory_order_relaxed);
  slot.block_generation.store(info.block_generation(),
                              std::memory_order_relaxed);
  slot.arena_block_generation.store(info.arena_block_generation(),
                                    std::memory_order_relaxed);
  slot.seq.store(even_ver, std::memory_order_release);

  // Dekker seq_cst ordering guarantees no lost wakeup with sleeping waiters
  // while skipping FUTEX_WAKE syscalls completely when no waiters are parked.
  ind->futex_word.fetch_add(1, std::memory_order_seq_cst);
  if (ind->global_waiters.load(std::memory_order_seq_cst) > 0) {
    FutexWakeAll(&ind->futex_word);
  }
  ChannelShard& shard = ind->shards[ShardIndex(info.channel_id())];
  shard.futex_word.fetch_add(1, std::memory_order_seq_cst);
  if (shard.waiters.load(std::memory_order_seq_cst) > 0) {
    FutexWakeAll(&shard.futex_word);
  }
  return true;
}

bool FutexNotifier::Listen(int timeout_ms, ReadableInfo* info) {
  return ListenWithSpin(timeout_ms, 0, info);
}

bool FutexNotifier::ListenWithSpin(int timeout_ms, uint32_t spin_us,
                                   ReadableInfo* info) {
  return ListenForChannel(0, timeout_ms, spin_us, info);
}

bool FutexNotifier::ListenForChannel(uint64_t channel_id, int timeout_ms,
                                     uint32_t spin_us, ReadableInfo* info) {
  if (info == nullptr) {
    AERROR << "info nullptr.";
    return false;
  }

  active_ops_.fetch_add(1, std::memory_order_acq_rel);
  OpGuard guard{&active_ops_};

  if (is_shutdown_.load(std::memory_order_acquire)) {
    ADEBUG << "futex notifier is shutdown.";
    return false;
  }
  Indicator* ind = indicator_.load(std::memory_order_acquire);
  if (ind == nullptr) {
    return false;
  }

  const bool channel_filtered = (channel_id != 0);
  std::shared_ptr<std::atomic<uint64_t>> owned_cursor;
  std::atomic<uint64_t>* cursor = &next_seq_;
  if (channel_filtered) {
    owned_cursor = GetChannelCursor(channel_id);
    cursor = owned_cursor.get();
  }
  std::atomic<uint32_t>* wait_word =
      channel_filtered ? &ind->shards[ShardIndex(channel_id)].futex_word
                       : &ind->futex_word;
  std::atomic<uint32_t>* waiter_count =
      channel_filtered ? &ind->shards[ShardIndex(channel_id)].waiters
                       : &ind->global_waiters;

  const uint64_t start_ns = timeout_ms > 0 ? NowMonotonicNs() : 0;
  const uint64_t deadline_ns =
      timeout_ms > 0 ? start_ns + static_cast<uint64_t>(timeout_ms) * 1000000ULL
                     : 0;
  // Bound the poll even if the caller supplies an excessive budget. Never
  // restart it after a spurious wake or a partially published slot.
  constexpr uint32_t kMaxSpinUs = 50;
  const uint64_t spin_until =
      timeout_ms > 0 ? start_ns + std::min(spin_us, kMaxSpinUs) * 1000ULL : 0;

  uint32_t incomplete_spins = 0;

  while (true) {
    // Capture futex word BEFORE checking is_shutdown_ and ring buffer to avoid
    // lost wakeups from both Notify() and Shutdown().
    const uint32_t observed_futex =
        wait_word->load(std::memory_order_acquire);
    if (is_shutdown_.load(std::memory_order_acquire)) {
      return false;
    }

    const uint64_t seq = ind->next_seq.load(std::memory_order_acquire);
    uint64_t local_next = cursor->load(std::memory_order_acquire);

    if (seq > local_next) {
      if (seq - local_next >= kBufLength) {
        local_next = seq - 1;
        AdvanceCursorMax(cursor, local_next);
      }

      const uint64_t idx = local_next % kBufLength;
      const Slot& slot = ind->slots[idx];
      const uint64_t ver_before = slot.seq.load(std::memory_order_acquire);
      const uint64_t expected_min_even = (local_next + 1) * 2;

      if ((ver_before & 1ULL) == 0 && ver_before >= expected_min_even) {
        const uint64_t host_id = slot.host_id.load(std::memory_order_relaxed);
        const int32_t block_index =
            slot.block_index.load(std::memory_order_relaxed);
        const int32_t arena_block_index =
            slot.arena_block_index.load(std::memory_order_relaxed);
        const uint64_t slot_channel_id =
            slot.channel_id.load(std::memory_order_relaxed);
        const uint64_t block_generation =
            slot.block_generation.load(std::memory_order_relaxed);
        const uint64_t arena_block_generation =
            slot.arena_block_generation.load(std::memory_order_relaxed);
        std::atomic_thread_fence(std::memory_order_acquire);
        const uint64_t ver_after = slot.seq.load(std::memory_order_relaxed);

        if (ver_before == ver_after) {
          AdvanceCursorMax(cursor, ver_after / 2);
          if (channel_filtered && slot_channel_id != channel_id) {
            continue;
          }
          info->set_host_id(host_id);
          info->set_block_index(block_index);
          info->set_arena_block_index(arena_block_index);
          info->set_channel_id(slot_channel_id);
          info->set_block_generation(block_generation);
          info->set_arena_block_generation(arena_block_generation);
          return true;
        }
        // Overwritten mid-read; monotonically resync past this slot.
        AdvanceCursorMax(cursor, (ver_after + 1) / 2);
        continue;
      }

      // Writer reserved seq via fetch_add but hasn't finished writing slot yet
      // (or crashed mid-write). Bound spinning and honor timeout_ms.
      ++incomplete_spins;
      if (timeout_ms <= 0 && incomplete_spins > 64) {
        return false;
      }
      const uint64_t now_ns = timeout_ms > 0 ? NowMonotonicNs() : 0;
      if (now_ns < spin_until) {
        CpuRelax();
        continue;
      }
      if (timeout_ms > 0 && now_ns >= deadline_ns) {
        // Skip wedged slot from a crashed writer if deadline expired.
        AdvanceCursorMax(cursor, local_next + 1);
        return false;
      }
      if (incomplete_spins <= 64) {
        std::this_thread::yield();
      } else {
        std::this_thread::sleep_for(std::chrono::microseconds(50));
      }
      continue;
    }

    incomplete_spins = 0;

    if (timeout_ms <= 0) {
      return false;
    }

    const uint64_t now_ns = NowMonotonicNs();
    if (now_ns >= deadline_ns) {
      return false;
    }
    if (now_ns < spin_until) {
      CpuRelax();
      continue;
    }
    const uint64_t remain_ns = deadline_ns - now_ns;
    struct timespec ts {};
    ts.tv_sec = static_cast<time_t>(remain_ns / 1000000000ULL);
    ts.tv_nsec = static_cast<long>(remain_ns % 1000000000ULL);

    WaiterGuard waiter_guard(waiter_count);
    // Re-verify futex word and shutdown flag after publishing waiter_count
    // (Dekker pair with Notify()'s seq_cst increment + waiters load).
    if (is_shutdown_.load(std::memory_order_acquire)) {
      return false;
    }
    if (wait_word->load(std::memory_order_seq_cst) != observed_futex) {
      continue;
    }
    const int rc = FutexWait(wait_word, observed_futex, &ts);
    if (rc == -1 && errno == ETIMEDOUT) {
      return false;
    }
  }
}

bool FutexNotifier::Init() { return OpenOrCreate(); }

bool FutexNotifier::OpenOrCreate() {
  int fd = shm_permissions::CreateExclusive(shm_name_.c_str(), 0644, 0);
  if (fd < 0) {
    if (errno == EEXIST || errno == EACCES) {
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

  // ftruncate() zero-fills a newly created POSIX shm segment; avoid
  // placement-new over live atomic fields concurrently observed by OpenOnly().
  Indicator* ind = reinterpret_cast<Indicator*>(managed_shm_);
  ind->version.store(kVersion, std::memory_order_relaxed);
  ind->magic.store(kMagic, std::memory_order_release);
  indicator_.store(ind, std::memory_order_release);
  return true;
}

bool FutexNotifier::OpenOnly() {
  int fd =
      shm_permissions::OpenExistingReadWrite(shm_name_.c_str(), 0, true);
  if (fd < 0) {
    AERROR << "open futex notifier shm failed: " << strerror(errno);
    return false;
  }

  // Wait up to 500ms if creator has not yet completed ftruncate().
  struct stat st {};
  for (int i = 0; i < 1000; ++i) {
    if (fstat(fd, &st) == 0 && static_cast<size_t>(st.st_size) >= shm_size_) {
      break;
    }
    std::this_thread::sleep_for(std::chrono::microseconds(500));
  }

  if (static_cast<size_t>(st.st_size) < shm_size_) {
    AERROR << "futex notifier shm size mismatch (" << st.st_size << " < "
           << shm_size_ << ") on " << shm_name_;
    close(fd);
    return false;
  }

  managed_shm_ =
      mmap(nullptr, shm_size_, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  close(fd);
  if (managed_shm_ == MAP_FAILED) {
    AERROR << "mmap futex notifier shm failed: " << strerror(errno);
    managed_shm_ = nullptr;
    return false;
  }

  Indicator* ind = reinterpret_cast<Indicator*>(managed_shm_);

  for (int i = 0; i < 1000; ++i) {
    if (ind->magic.load(std::memory_order_acquire) == kMagic &&
        ind->version.load(std::memory_order_acquire) == kVersion) {
      indicator_.store(ind, std::memory_order_release);
      return true;
    }
    std::this_thread::sleep_for(std::chrono::microseconds(500));
  }

  AERROR << "futex notifier magic/version mismatch on " << shm_name_;
  Reset();
  return false;
}

void FutexNotifier::Reset() {
  indicator_.store(nullptr, std::memory_order_release);
  if (managed_shm_ != nullptr) {
    munmap(managed_shm_, shm_size_);
    managed_shm_ = nullptr;
  }
}

}  // namespace transport
}  // namespace cyber
}  // namespace apollo
