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
#include <type_traits>

#include <linux/futex.h>

#include "cyber/common/log.h"
#include "cyber/transport/shm/shm_permissions.h"

namespace apollo {
namespace cyber {
namespace transport {

namespace {

// Frozen pre-sharding wire format. The reserved word is not a waiter count,
// and old peers always sleep on the global futex.
struct LegacyIndicator {
  std::atomic<uint32_t> magic;
  std::atomic<uint32_t> version;
  std::atomic<uint32_t> futex_word;
  uint32_t reserved;
  std::atomic<uint64_t> next_seq;
  FutexNotifier::SlotFields slots[FutexNotifier::kBufLength];
};
static_assert(offsetof(LegacyIndicator, slots) == 24 &&
              sizeof(LegacyIndicator) == 196632);
static_assert(offsetof(FutexNotifier::Indicator, futex_word) == 64 &&
              offsetof(FutexNotifier::Indicator, next_seq) == 128 &&
              offsetof(FutexNotifier::Indicator, shards) == 192 &&
              offsetof(FutexNotifier::Indicator, slots) == 4288 &&
              sizeof(FutexNotifier::Indicator) == 266432);

template <typename Fn>
decltype(auto) WithRing(void* mapping, uint32_t version, Fn fn) {
  if (version == FutexNotifier::kLegacyVersion) {
    return fn(static_cast<LegacyIndicator*>(mapping));
  }
  return fn(static_cast<FutexNotifier::Indicator*>(mapping));
}

#if defined(SYS_futex)
constexpr long kFutexSyscall = SYS_futex;
#elif defined(SYS_futex_time64)
constexpr long kFutexSyscall = SYS_futex_time64;
#endif

int FutexWait(std::atomic<uint32_t>* addr, uint32_t expected,
              uint64_t deadline_ns) {
  // FUTEX_WAIT_BITSET accepts an absolute CLOCK_MONOTONIC deadline, so
  // descheduling between the last clock read and syscall cannot extend it.
  const struct timespec deadline {
    static_cast<time_t>(deadline_ns / 1000000000ULL),
    static_cast<long>(deadline_ns % 1000000000ULL)
  };
  return static_cast<int>(syscall(
      kFutexSyscall, reinterpret_cast<uint32_t*>(addr), FUTEX_WAIT_BITSET,
      expected, &deadline, nullptr, FUTEX_BITSET_MATCH_ANY));
}

int FutexWakeAll(std::atomic<uint32_t>* addr) {
  return static_cast<int>(syscall(kFutexSyscall,
                                  reinterpret_cast<uint32_t*>(addr), FUTEX_WAKE,
                                  INT_MAX, nullptr, nullptr, 0));
}

inline void CpuRelax() {
#if defined(__aarch64__) ||                          \
    (defined(__arm__) &&                             \
     (__ARM_ARCH >= 7 || defined(__ARM_ARCH_6K__) || \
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
    if (counter) counter->fetch_add(1, std::memory_order_seq_cst);
  }
  ~WaiterGuard() {
    if (counter) counter->fetch_sub(1, std::memory_order_acq_rel);
  }
};

}  // namespace

uint32_t FutexNotifier::ConfiguredVersion() {
  const char* v = std::getenv("CYBER_FUTEX_NOTIFIER_VERSION");
  if (!v || !*v || std::strcmp(v, "4") == 0) return kVersion;
  return std::strcmp(v, "3") == 0 ? kLegacyVersion : 0;
}

size_t FutexNotifier::ShmSize(uint32_t version) {
  if (version == kLegacyVersion) return sizeof(LegacyIndicator);
  return version == kVersion ? sizeof(Indicator) : 0;
}

std::string FutexNotifier::DefaultShmName() {
  const char* env_name = std::getenv("CYBER_FUTEX_NOTIFIER_SHM");
  if (env_name != nullptr && env_name[0] != '\0') {
    if (env_name[0] == '/') {
      return std::string(env_name);
    }
    return "/" + std::string(env_name);
  }
  return VersionedShmName(ConfiguredVersion());
}

std::string FutexNotifier::VersionedShmName(uint32_t version) {
  return "/cyber_futex_notifier_v11_v" + std::to_string(version);
}

bool FutexNotifier::ValidConfiguration(const std::string& name,
                                       uint32_t version) {
  if (!ShmSize(version) || name.empty() || name == "/") return false;
  const auto path = name.front() == '/' ? name : "/" + name;
  const auto other = version == kVersion ? kLegacyVersion : kVersion;
  return path.find('/', 1) == std::string::npos &&
         path.find('\0') == std::string::npos &&
         path != VersionedShmName(other);
}

namespace {
std::atomic<uint64_t> g_futex_notifier_instance_id{1};

}  // namespace

FutexNotifier::FutexNotifier() : FutexNotifier(DefaultShmName()) {}

FutexNotifier::FutexNotifier(const std::string& shm_name)
    : shm_name_(shm_name),
      protocol_version_(ConfiguredVersion()),
      shm_size_(ShmSize(protocol_version_)),
      instance_id_(g_futex_notifier_instance_id.fetch_add(
          1, std::memory_order_relaxed)) {
  if (shm_name_.empty() || shm_name_[0] != '/') {
    shm_name_ = "/" + shm_name_;
  }
  if (!Init()) {
    AERROR << "fail to init futex notifier on " << shm_name_;
    is_shutdown_.store(true, std::memory_order_release);
    return;
  }
  init_seq_ = WithRing(managed_shm_, protocol_version_, [](auto* ind) {
    return ind->next_seq.load(std::memory_order_acquire);
  });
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
  // Pair with the operation entry checks below. Either shutdown observes
  // the in-flight operation or the operation sees shutdown before mapping.
  if (is_shutdown_.exchange(true, std::memory_order_seq_cst)) {
    return;
  }

  void* mapping = indicator_.load(std::memory_order_acquire);
  auto wake_all_words = [this, mapping]() {
    if (!mapping) return;
    WithRing(mapping, protocol_version_, [](auto* ind) {
      ind->futex_word.fetch_add(1, std::memory_order_seq_cst);
      FutexWakeAll(&ind->futex_word);
      if constexpr (std::is_same_v<decltype(ind), Indicator*>) {
        for (uint32_t i = 0; i < kChannelShards; ++i) {
          ind->shards[i].futex_word.fetch_add(1, std::memory_order_seq_cst);
          if (ind->shards[i].waiters.load(std::memory_order_seq_cst) > 0) {
            FutexWakeAll(&ind->shards[i].futex_word);
          }
        }
      }
    });
  };
  wake_all_words();

  // Wait until all active Notify()/Listen() operations drain before unmapping.
  while (active_ops_.load(std::memory_order_seq_cst) > 0) {
    wake_all_words();
    std::this_thread::sleep_for(std::chrono::microseconds(200));
  }

  Reset();
}

bool FutexNotifier::Notify(const ReadableInfo& info) {
  active_ops_.fetch_add(1, std::memory_order_seq_cst);
  OpGuard guard{&active_ops_};

  if (is_shutdown_.load(std::memory_order_seq_cst)) {
    ADEBUG << "futex notifier is shutdown.";
    return false;
  }
  void* mapping = indicator_.load(std::memory_order_acquire);
  if (!mapping) return false;
  return WithRing(mapping, protocol_version_,
                  [&](auto* ind) { return NotifyImpl(ind, info); });
}

template <typename Ring>
bool FutexNotifier::NotifyImpl(Ring* ind, const ReadableInfo& info) {
  const uint64_t seq = ind->next_seq.fetch_add(1, std::memory_order_acq_rel);
  const uint64_t idx = seq % kBufLength;
  auto& slot = ind->slots[idx];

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
  if constexpr (std::is_same_v<Ring, Indicator>) {
    if (ind->global_waiters.load(std::memory_order_seq_cst) > 0) {
      FutexWakeAll(&ind->futex_word);
    }
    ChannelShard& shard = ind->shards[ShardIndex(info.channel_id())];
    shard.futex_word.fetch_add(1, std::memory_order_seq_cst);
    if (shard.waiters.load(std::memory_order_seq_cst) > 0) {
      FutexWakeAll(&shard.futex_word);
    }
  } else {
    FutexWakeAll(&ind->futex_word);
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
  ListenBudget budget(timeout_ms, spin_us);
  return ListenWithBudget(channel_id, budget, info);
}

bool FutexNotifier::ListenWithBudget(uint64_t channel_id, ListenBudget& budget,
                                     ReadableInfo* info) {
  if (info == nullptr) {
    AERROR << "info nullptr.";
    return false;
  }

  active_ops_.fetch_add(1, std::memory_order_seq_cst);
  OpGuard guard{&active_ops_};

  if (is_shutdown_.load(std::memory_order_seq_cst)) {
    ADEBUG << "futex notifier is shutdown.";
    return false;
  }
  void* mapping = indicator_.load(std::memory_order_acquire);
  if (!mapping) return false;
  return WithRing(mapping, protocol_version_, [&](auto* ind) {
    return ListenImpl(ind, channel_id, budget, info);
  });
}

bool FutexNotifier::FailOnTimeout(ListenBudget& budget) {
  // Retries with the same expired budget are still one receive operation.
  if (!budget.timeout_recorded_ &&
      !is_shutdown_.load(std::memory_order_acquire)) {
    budget.timeout_recorded_ = true;
    listen_timeouts_.fetch_add(1, std::memory_order_relaxed);
  }
  return false;
}

template <typename Ring>
bool FutexNotifier::ListenImpl(Ring* ind, uint64_t channel_id,
                               ListenBudget& budget, ReadableInfo* info) {
  const bool channel_filtered = (channel_id != 0);
  std::shared_ptr<std::atomic<uint64_t>> owned_cursor;
  std::atomic<uint64_t>* cursor = &next_seq_;
  if (channel_filtered) {
    owned_cursor = GetChannelCursor(channel_id);
    cursor = owned_cursor.get();
  }
  auto* wait_word = &ind->futex_word;
  std::atomic<uint32_t>* waiter_count = nullptr;
  if constexpr (std::is_same_v<Ring, Indicator>) {
    waiter_count = &ind->global_waiters;
    if (channel_filtered) {
      auto& shard = ind->shards[ShardIndex(channel_id)];
      wait_word = &shard.futex_word;
      waiter_count = &shard.waiters;
    }
  }

  // Start the budget on first use. A stale-block retry checks the original
  // deadline without rounding up to milliseconds or restarting the spin.
  uint64_t spin_until = 0;
  if (budget.timeout_ms_ > 0) {
    const uint64_t now_ns = NowMonotonicNs();
    if (!budget.deadline_ns_) {
      constexpr uint32_t kMaxSpinUs = 50;
      budget.deadline_ns_ =
          now_ns + static_cast<uint64_t>(budget.timeout_ms_) * 1000000ULL;
      spin_until = now_ns + std::min(budget.spin_us_, kMaxSpinUs) * 1000ULL;
    } else if (now_ns >= budget.deadline_ns_) {
      return FailOnTimeout(budget);
    }
  }
  const uint64_t deadline_ns = budget.deadline_ns_;
  uint32_t scanned = 0;

  while (true) {
    // Capture futex word BEFORE checking is_shutdown_ and ring buffer to avoid
    // lost wakeups from both Notify() and Shutdown().
    const uint32_t observed_futex = wait_word->load(std::memory_order_acquire);
    if (is_shutdown_.load(std::memory_order_acquire)) {
      return false;
    }

    // Read the cursor first. A concurrent claim must not put it ahead
    // of a stale head snapshot when computing the unsigned wrap distance.
    uint64_t local_next = cursor->load(std::memory_order_acquire);
    const uint64_t seq = ind->next_seq.load(std::memory_order_acquire);
    if (seq != local_next) {
      if (!deadline_ns) {
        if (!budget.remaining_) return false;
        --budget.remaining_;
      } else if (++scanned % 64 == 0 && NowMonotonicNs() >= deadline_ns) {
        return FailOnTimeout(budget);
      }
      // next_seq is exclusive. Exactly N pending slots are all still valid.
      // Never jump to the latest *global* notification before filtering.
      if (seq - local_next > kBufLength) {
        const uint64_t oldest = seq - kBufLength;
        if (!cursor->compare_exchange_strong(local_next, oldest,
                                             std::memory_order_acq_rel)) {
          continue;
        }
        overflow_events_.fetch_add(1, std::memory_order_relaxed);
        overwritten_slots_.fetch_add(oldest - local_next,
                                     std::memory_order_relaxed);
        local_next = oldest;
      }

      const uint64_t idx = local_next % kBufLength;
      const auto& slot = ind->slots[idx];
      const uint64_t ver_before = slot.seq.load(std::memory_order_acquire);
      const uint64_t expected_even = (local_next + 1) * 2;

      if (ver_before == expected_even) {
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

        if (ver_before == ver_after &&
            cursor->compare_exchange_strong(local_next, local_next + 1,
                                            std::memory_order_acq_rel)) {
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
        // Retry from the oldest retained position after a concurrent wrap
        // or after another reader has already claimed this notification.
        continue;
      }

      // Versions wrap twice per head cycle. Only equality proves a commit.
      // A newer lap is detected from the head, never by ordering versions.
      // Keep retries separate from the periodic scan timeout so a stalled
      // writer always gets the same deadline recovery and accounting.
      uint32_t retries = 0;
      while (ind->next_seq.load(std::memory_order_acquire) - local_next <=
                 kBufLength &&
             cursor->load(std::memory_order_acquire) == local_next &&
             slot.seq.load(std::memory_order_acquire) != expected_even) {
        if (!deadline_ns || is_shutdown_.load(std::memory_order_acquire)) {
          return false;
        }
        const uint64_t now_ns = NowMonotonicNs();
        if (now_ns >= deadline_ns) {
          if (slot.seq.load(std::memory_order_acquire) != expected_even &&
              ind->next_seq.load(std::memory_order_acquire) - local_next <=
                  kBufLength &&
              cursor->compare_exchange_strong(local_next, local_next + 1,
                                              std::memory_order_acq_rel)) {
            incomplete_slots_.fetch_add(1, std::memory_order_relaxed);
          }
          return FailOnTimeout(budget);
        }
        if (now_ns < spin_until) {
          CpuRelax();
        } else if (++retries <= 64) {
          std::this_thread::yield();
        } else {
          std::this_thread::sleep_for(std::chrono::nanoseconds(
              std::min<uint64_t>(50000, deadline_ns - now_ns)));
        }
      }
      continue;
    }

    if (!deadline_ns) return false;
    const uint64_t now_ns = NowMonotonicNs();
    if (now_ns >= deadline_ns) return FailOnTimeout(budget);
    if (now_ns < spin_until) {
      CpuRelax();
      continue;
    }

    WaiterGuard waiter_guard(waiter_count);
    // Re-verify futex word and shutdown flag after publishing waiter_count
    // (Dekker pair with Notify()'s seq_cst increment + waiters load).
    if (is_shutdown_.load(std::memory_order_acquire)) {
      return false;
    }
    if (wait_word->load(std::memory_order_seq_cst) != observed_futex) {
      continue;
    }
    const int rc = FutexWait(wait_word, observed_futex, deadline_ns);
    if ((rc == -1 && errno == ETIMEDOUT) || NowMonotonicNs() >= deadline_ns) {
      return FailOnTimeout(budget);
    }
  }
}

bool FutexNotifier::Init() {
  if (!ValidConfiguration(shm_name_, protocol_version_)) {
    AERROR << "Invalid CYBER_FUTEX_NOTIFIER_VERSION or reserved name "
           << shm_name_ << ". Select 3 or 4 for the entire SHM group.";
    return false;
  }
  return OpenOrCreate();
}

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
  WithRing(managed_shm_, protocol_version_, [this](auto* ind) {
    ind->version.store(protocol_version_, std::memory_order_relaxed);
    ind->magic.store(kMagic, std::memory_order_release);
  });
  indicator_.store(managed_shm_, std::memory_order_release);
  return true;
}

bool FutexNotifier::OpenOnly() {
  int fd = shm_permissions::OpenExistingReadWrite(shm_name_.c_str(), 0, true);
  if (fd < 0) {
    AERROR << "open futex notifier shm failed: " << strerror(errno);
    return false;
  }

  // Wait up to 500ms if creator has not yet completed ftruncate().
  struct stat st {};
  for (int i = 0; i < 1000; ++i) {
    if (fstat(fd, &st) == 0 && st.st_size > 0) {
      break;
    }
    std::this_thread::sleep_for(std::chrono::microseconds(500));
  }

  if (static_cast<size_t>(st.st_size) != shm_size_) {
    AERROR << "futex notifier shm size mismatch (" << st.st_size
           << " != " << shm_size_ << ") on " << shm_name_ << " for v"
           << protocol_version_
           << ". Check CYBER_FUTEX_NOTIFIER_VERSION on both endpoints.";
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

  for (int i = 0; i < 1000; ++i) {
    const auto magic = WithRing(managed_shm_, protocol_version_, [](auto* ind) {
      return ind->magic.load(std::memory_order_acquire);
    });
    if (magic != 0) {
      const auto version =
          WithRing(managed_shm_, protocol_version_, [](auto* ind) {
            return ind->version.load(std::memory_order_acquire);
          });
      if (magic != kMagic || version != protocol_version_) break;
      indicator_.store(managed_shm_, std::memory_order_release);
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
