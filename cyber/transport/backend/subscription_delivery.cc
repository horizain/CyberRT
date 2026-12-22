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

#include "cyber/transport/backend/subscription_delivery.h"

#include <algorithm>
#include <array>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <limits>
#include <memory>
#include <mutex>
#include <new>
#include <optional>
#include <thread>
#include <utility>
#include <vector>

#if defined(__linux__)
#include <pthread.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

#include "cyber/base/rt_mutex.h"
#include "cyber/message/raw_message.h"
#include "cyber/transport/backend/callback_thread.h"
#include "cyber/transport/backend/delivery_time.h"

namespace apollo {
namespace cyber {
namespace transport {

using delivery_time::CheckTtl;
using delivery_time::MsToNs;
using delivery_time::SteadyNowNs;
using delivery_time::TtlStatus;
using delivery_time::WallNowNs;

namespace {

constexpr uint64_t kSlowCallbackNs = 3000000ULL;

thread_local int64_t g_ingress_ns = 0;
thread_local DeliveryTiming* g_timing = nullptr;

#if defined(__linux__)
// Save the originating policy before applying a dedicated worker's overrides.
// A callback can itself be the first user of the shared pool. In that case,
// bootstrap the pool with the original settings without retuning the callback
// thread or prestarting idle workers on dedicated-only subscriptions.
struct PoolOrigin {
  cpu_set_t cpus{};
  int policy = 0;
  sched_param param{};

  int Capture() noexcept {
    const auto tid = pthread_self();
    const int rc = pthread_getaffinity_np(tid, sizeof(cpus), &cpus);
    return rc ? rc : pthread_getschedparam(tid, &policy, &param);
  }

  bool Restore() const noexcept {
    const auto tid = pthread_self();
    return pthread_setschedparam(tid, policy, &param) == 0 &&
           pthread_setaffinity_np(tid, sizeof(cpus), &cpus) == 0;
  }
};

thread_local std::optional<PoolOrigin> g_pool_origin;
#endif

int CurrentCpu() noexcept {
#if defined(__linux__)
  return sched_getcpu();
#else
  return -1;
#endif
}

int CurrentTid() noexcept {
#if defined(__linux__)
  return static_cast<int>(::syscall(SYS_gettid));
#else
  return -1;
#endif
}

std::atomic<size_t> g_worker_count{0};

DeliveryStats& GlobalDeliveryStats() noexcept {
  static DeliveryStats* stats = new DeliveryStats();
  return *stats;
}

struct IngressScope {
  int64_t saved;

  DeliveryTiming* saved_timing;

  IngressScope(int64_t ingress_ns, DeliveryTiming* timing) noexcept
      : saved(g_ingress_ns), saved_timing(g_timing) {
    g_ingress_ns = ingress_ns;
    g_timing = timing;
  }

  ~IngressScope() {
    g_ingress_ns = saved;
    g_timing = saved_timing;
  }
};

struct DeliveryStateBase {
  virtual ~DeliveryStateBase() = default;
  virtual void Stop() = 0;
  virtual void ProcessOne(
      const std::shared_ptr<DeliveryStateBase>& self) = 0;
};

}  // namespace

std::thread StartCallbackThread(std::function<void()> body) {
#if defined(__linux__)
  return std::thread([body = std::move(body), origin = g_pool_origin] {
    g_pool_origin = origin;
    body();
  });
#else
  return std::thread(std::move(body));
#endif
}

int ApplyCallbackThreadSettings(ThreadSettings settings) noexcept {
#if defined(__linux__)
  if (settings.Enabled() && !g_pool_origin) {
    if (int rc = g_pool_origin.emplace().Capture()) {
      g_pool_origin.reset();
      return rc;
    }
  }
#endif
  return settings.ApplyToCurrent();
}

void SubscriptionDelivery::OwnedRawCallback::operator()(
    const void* data, size_t size, const MessageInfo& info) const {
  // Direct (no delivery object) callbacks may run synchronously inside a
  // different traced callback. Never expose that outer sample's timestamps.
  IngressScope scope(0, nullptr);
  invoke(data, size, info, nullptr);
}

struct SubscriptionDelivery::State : DeliveryStateBase {
  struct Item {
    std::unique_ptr<uint8_t[]> buf;
    std::unique_ptr<message::RawMessage> raw;
    bool reused_raw = false;
    DeliveryTiming timing;
    std::unique_ptr<Item> next_evicted;
    size_t cap = 0;
    size_t size = 0;
    MessageInfo info;
    int64_t ingress_steady_ns = 0;
    uint64_t initial_age_ns = 0;

    bool CopyFrom(const void* data, size_t n) noexcept {
      if (n == 0) {
        size = 0;
        return true;
      }
      if (cap < n) {
        std::unique_ptr<uint8_t[]> fresh(new (std::nothrow) uint8_t[n]);
        if (!fresh) {
          return false;
        }
        buf = std::move(fresh);
        cap = n;
      }
      std::memcpy(buf.get(), data, n);
      size = n;
      return true;
    }
  };

  static constexpr size_t kMaxRecycledItems = 8;
  static constexpr size_t kMaxRecycledBytesCap = 4u * 1024u * 1024u;
  static constexpr size_t kShrinkThresholdBytes = 64u * 1024u;

  DeliveryOptions opts;
  std::shared_ptr<Callback> callback;
  std::shared_ptr<DeliveryStats> stats;
  // Fixed-capacity pre-allocated ring queue: zero heap allocations on 1 kHz
  // push_back / pop_front hot paths (unlike std::deque chunk alloc/free).
  struct RingQueue {
    std::vector<std::unique_ptr<Item>> slots;
    size_t head = 0;
    size_t count = 0;

    void init(size_t cap) {
      slots.clear();
      slots.resize(cap > 0 ? cap : 1);
      head = 0;
      count = 0;
    }

    bool empty() const noexcept { return count == 0; }
    size_t size() const noexcept { return count; }

    std::unique_ptr<Item>& front() noexcept { return slots[head]; }
    std::unique_ptr<Item>& back() noexcept {
      return slots[(head + count - 1) % slots.size()];
    }

    void push_back(std::unique_ptr<Item> item) noexcept {
      slots[(head + count) % slots.size()] = std::move(item);
      ++count;
    }

    void pop_front() noexcept {
      slots[head].reset();
      head = (head + 1) % slots.size();
      --count;
    }

    void drain_to(std::vector<std::unique_ptr<Item>>& out) {
      out.reserve(out.size() + count);
      while (count > 0) {
        out.push_back(std::move(slots[head]));
        head = (head + 1) % slots.size();
        --count;
      }
      head = 0;
    }
  };

  std::atomic<bool> accepting_fast{true};
  base::RtMutex mtx;
  base::RtConditionVariable cv;
  RingQueue queue;
  base::RtMutex pool_mtx;
  std::vector<std::unique_ptr<Item>> free_items;
  // Only used by asynchronous Reader<RawMessage> subscriptions. Each
  // subscription has its own cache. Queued or externally held messages
  // never enter it until their last shared owner releases them.
  std::array<std::unique_ptr<message::RawMessage>, kMaxRecycledItems> raw_cache;
  size_t raw_cached = 0;
  bool owned_raw = false;
  std::weak_ptr<State> recycle_owner;
  size_t recycled_bytes = 0;
  bool pool_closed = false;
  size_t bytes = 0;
  bool accepting = true;
  bool scheduled = false;
  std::thread dedicated;
  bool worker_ready = false;
  bool worker_joined = true;
  std::thread::id worker_id;
  std::thread::id releasing_id;
  int worker_error = 0;
  bool callback_released = false;
  int slow_score = 0;
  bool slow = false;
  std::vector<std::thread::id> active;
  bool dedicated_active = false;

  ~State() override {
    // Last handle destroyed inside its own callback. RunDedicated's shared
    // reference kept the state alive until this thread finished its work.
    if (dedicated.joinable()) dedicated.detach();
  }

#if defined(__linux__)
  const pid_t owner_pid = getpid();
#endif

  bool InheritedDedicated() const noexcept {
#if defined(__linux__)
    return opts.mode == DeliveryMode::kDedicated && getpid() != owner_pid;
#else
    return false;
#endif
  }

  void Stop() override;

  size_t CacheLimit() const noexcept {
    return std::min<size_t>(
        opts.max_bytes,
        std::min<size_t>(std::max<size_t>(opts.max_bytes / 4, 4096u),
                         kMaxRecycledBytesCap));
  }

  void ReturnRaw(std::unique_ptr<message::RawMessage> msg) noexcept {
    if (!accepting_fast.load(std::memory_order_acquire)) return;
    const size_t cap = msg->message.capacity();
    if (cap > CacheLimit() ||
        (cap > kShrinkThresholdBytes && msg->message.size() < cap / 2)) {
      return;
    }
    msg->timestamp = 0;
    msg->message.clear();
    std::lock_guard<base::RtMutex> lk(pool_mtx);
    if (pool_closed || raw_cached >= raw_cache.size() ||
        raw_cached >= opts.capacity || recycled_bytes + cap > CacheLimit()) {
      return;
    }
    raw_cache[raw_cached++] = std::move(msg);
    recycled_bytes += cap;
  }

  bool CopyRaw(Item* item, const void* data, size_t size) noexcept {
    if (size > static_cast<size_t>(std::numeric_limits<int>::max())) {
      return false;
    }
    try {
      std::unique_ptr<message::RawMessage> msg;
      {
        std::lock_guard<base::RtMutex> lk(pool_mtx);
        // An application may retain a tiny message indefinitely. Never let
        // it pin a large previous frame's allocation. Bounded best-fit search
        // also avoids growing a smaller buffer and counting it as a hit.
        size_t best = raw_cached;
        size_t ceiling = std::max<size_t>(256, size * 2);
        for (size_t i = 0; i < raw_cached; ++i) {
          const size_t cap = raw_cache[i]->message.capacity();
          if (cap >= size && cap <= ceiling) {
            best = i;
            ceiling = cap;
          }
        }
        if (best != raw_cached) {
          msg = std::move(raw_cache[best]);
          --raw_cached;
          if (best != raw_cached) raw_cache[best] = std::move(raw_cache[raw_cached]);
          recycled_bytes -= msg->message.capacity();
        }
      }
      const bool cached = static_cast<bool>(msg);
      if (!msg) msg = std::make_unique<message::RawMessage>();
      const auto previous = reinterpret_cast<uintptr_t>(msg->message.data());
      // Parse once, directly from the borrowed transport sample into the
      // final, mutable string. No sample pointer escapes Submit().
      if (!msg->ParseFromArray(data, static_cast<int>(size))) return false;
      const bool same = previous == reinterpret_cast<uintptr_t>(msg->message.data());
      if (!same) IncField(&DeliveryStats::raw_payload_allocations);
      item->reused_raw = cached && same;
      item->raw = std::move(msg);
      item->size = size;
      return true;
    } catch (...) {
      return false;
    }
  }

  std::unique_ptr<Item> AcquireItem() noexcept {
    {
      std::lock_guard<base::RtMutex> lk(pool_mtx);
      if (!free_items.empty()) {
        auto item = std::move(free_items.back());
        free_items.pop_back();
        recycled_bytes -= item->cap;
        item->next_evicted.reset();
        return item;
      }
    }
    return std::unique_ptr<Item>(new (std::nothrow) Item());
  }

  void RecycleItem(std::unique_ptr<Item> item) noexcept {
    if (!item || !accepting_fast.load(std::memory_order_acquire)) {
      return;
    }
    item->next_evicted.reset();
    // Expiration and eviction never need a shared_ptr control block.
    if (item->raw) ReturnRaw(std::move(item->raw));
    item->reused_raw = false;
    if (item->cap > kShrinkThresholdBytes && item->size * 2 < item->cap) {
      item->buf.reset();
      item->cap = 0;
    }
    item->size = 0;
    const size_t max_items =
        std::min<size_t>(static_cast<size_t>(opts.capacity), kMaxRecycledItems);
    const size_t max_pool_bytes = CacheLimit();
    std::lock_guard<base::RtMutex> lk(pool_mtx);
    if (pool_closed || !accepting_fast.load(std::memory_order_acquire) ||
        free_items.size() >= max_items ||
        recycled_bytes + item->cap > max_pool_bytes) {
      return;
    }
    try {
      recycled_bytes += item->cap;
      free_items.push_back(std::move(item));
    } catch (...) {
      recycled_bytes -= item->cap;
    }
  }

  void DrainPool() noexcept {
    std::vector<std::unique_ptr<Item>> dropped;
    decltype(raw_cache) dropped_raw;
    {
      std::lock_guard<base::RtMutex> lk(pool_mtx);
      pool_closed = true;
      raw_cache.swap(dropped_raw);
      raw_cached = 0;
      dropped.swap(free_items);
      recycled_bytes = 0;
    }
  }

  void IncField(std::atomic<uint64_t> DeliveryStats::* field) noexcept {
    if (field != &DeliveryStats::raw_handoffs &&
        field != &DeliveryStats::raw_buffer_reuses &&
        field != &DeliveryStats::raw_payload_allocations) {
      (GlobalDeliveryStats().*field).fetch_add(1, std::memory_order_relaxed);
    }
    if (stats) {
      (stats.get()->*field).fetch_add(1, std::memory_order_relaxed);
    }
  }

  void MaxField(std::atomic<uint64_t> DeliveryStats::* field,
                uint64_t value) noexcept {
    if (!stats) {
      return;
    }
    auto& counter = stats.get()->*field;
    uint64_t cur = counter.load(std::memory_order_relaxed);
    while (value > cur && !counter.compare_exchange_weak(
                              cur, value, std::memory_order_relaxed)) {
    }
  }

  void IncTimeFail(bool invalid) noexcept {
    IncField(invalid ? &DeliveryStats::invalid_time : &DeliveryStats::expired);
  }

  void SyncPending() noexcept {
    if (!stats) {
      return;
    }
    const uint64_t pending = static_cast<uint64_t>(queue.size());
    stats->pending.store(pending, std::memory_order_relaxed);
    MaxField(&DeliveryStats::peak_pending, pending);
  }

  bool IsSelfActiveLocked() const noexcept {
    const auto self = std::this_thread::get_id();
    for (const auto& id : active) {
      if (id == self) {
        return true;
      }
    }
    return false;
  }

  void RemoveSelfActiveLocked() noexcept {
    const auto self = std::this_thread::get_id();
    for (auto it = active.begin(); it != active.end(); ++it) {
      if (*it == self) {
        active.erase(it);
        return;
      }
    }
  }

  void UpdateSlowLocked(uint64_t elapsed_ns) noexcept {
    if (elapsed_ns > kSlowCallbackNs) {
      if (slow_score < 4) {
        ++slow_score;
      }
      if (slow_score >= 2) {
        slow = true;
      }
    } else {
      if (slow_score > 0) {
        --slow_score;
      }
      if (slow_score == 0) {
        slow = false;
      }
    }
  }

  uint64_t Invoke(const std::shared_ptr<Callback>& cb, const void* data,
                  size_t size, const MessageInfo& info,
                  int64_t ingress_ns, DeliveryTiming* timing,
                  std::unique_ptr<message::RawMessage> owner = nullptr,
                  bool reused = false) noexcept {
    const int64_t start = SteadyNowNs();
    bool ok = true;
    if (cb && *cb) {
      IngressScope ingress_scope(ingress_ns, timing);
      try {
        if (owner) {
          // The queue holds unique ownership through the TTL checks. Only
          // surviving samples acquire shared ownership, on the worker.
          std::shared_ptr<message::RawMessage> raw(
              owner.release(), [weak = recycle_owner](
                                   message::RawMessage* p) noexcept {
                std::unique_ptr<message::RawMessage> buffer(p);
                if (auto state = weak.lock()) {
                  state->ReturnRaw(std::move(buffer));
                }
              });
          if (reused) IncField(&DeliveryStats::raw_buffer_reuses);
          IncField(&DeliveryStats::raw_handoffs);
          if (stats) {
            stats->raw_handoff_bytes.fetch_add(size, std::memory_order_relaxed);
          }
          const void* bytes = raw->message.data();
          cb->target<OwnedRawCallback>()->invoke(bytes, size, info,
                                                 std::move(raw));
        } else if (owned_raw) {
          cb->target<OwnedRawCallback>()->invoke(data, size, info, nullptr);
        } else {
          (*cb)(data, size, info);
        }
      } catch (...) {
        ok = false;
        IncField(&DeliveryStats::exceptions);
      }
    }
    if (ok) {
      IncField(&DeliveryStats::delivered);
    }
    int64_t elapsed = SteadyNowNs() - start;
    if (elapsed < 0) {
      elapsed = 0;
    }
    MaxField(&DeliveryStats::max_callback_ns, static_cast<uint64_t>(elapsed));
    return static_cast<uint64_t>(elapsed);
  }

  bool StartDedicated(const std::shared_ptr<State>& self);
  void RunDedicated(const std::shared_ptr<State>& self);
  void ExecuteItem(std::unique_ptr<Item> item, std::shared_ptr<Callback> cb,
                   bool* invoked_out = nullptr,
                   uint64_t* elapsed_out = nullptr) noexcept;
  void ProcessOne(const std::shared_ptr<DeliveryStateBase>& self) override;
  bool EnqueueReady(const std::shared_ptr<DeliveryStateBase>& self,
                    bool slow_queue);
};

namespace {

class DeliveryPool {
 public:
  static DeliveryPool& Instance() {
    static DeliveryPool* pool = new DeliveryPool();
    return *pool;
  }

  bool TrackDedicated(const std::shared_ptr<DeliveryStateBase>& owner) {
    if (IsInheritedChild()) return false;
    std::lock_guard<std::mutex> lk(mtx_);
    if (stopping_ || !RegisterShutdownLocked()) return false;
    std::erase_if(dedicated_, [](const auto& ptr) { return ptr.expired(); });
    dedicated_.emplace_back(owner);
    return true;
  }

  bool EnsureStarted() noexcept {
    if (IsInheritedChild()) {
      return false;
    }
#if defined(__linux__)
    if (g_pool_origin && !g_worker_count.load(std::memory_order_acquire)) {
      bool ready = false;
      try {
        std::thread bootstrap([this, &ready, origin = *g_pool_origin] {
          ready = origin.Restore() && EnsureStarted();
        });
        bootstrap.join();
      } catch (...) {
        return false;
      }
      return ready;
    }
#endif
    std::lock_guard<std::mutex> lk(mtx_);
    if (stopping_) {
      return false;
    }
    if (started_) {
      return worker_count_ > 0;
    }
    if (!RegisterShutdownLocked()) {
      worker_count_ = 0;
      g_worker_count.store(0, std::memory_order_release);
      return false;
    }
    started_ = true;
    size_t target = 2;
    const unsigned hw = std::thread::hardware_concurrency();
    if (hw != 0) {
      target = static_cast<size_t>(hw);
    }
    if (target < 2) {
      target = 2;
    }
    if (target > 8) {
      target = 8;
    }
    try {
      workers_.reserve(target);
    } catch (...) {
      target = 0;
    }
    for (size_t i = 0; i < target; ++i) {
      try {
        workers_.emplace_back(&DeliveryPool::WorkerMain, this, i);
      } catch (...) {
        break;
      }
    }
    worker_count_ = workers_.size();
    g_worker_count.store(worker_count_, std::memory_order_release);
    return worker_count_ > 0;
  }

  bool Enqueue(const std::shared_ptr<DeliveryStateBase>& state,
               bool slow) noexcept {
    if (!state || IsInheritedChild()) {
      return false;
    }
    bool wake_fast = false;
    bool wake_regular = false;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      if (!started_ || worker_count_ == 0 || stopping_) {
        return false;
      }
      try {
        std::weak_ptr<DeliveryStateBase> token(state);
        if (slow) {
          slow_queue_.push_back(std::move(token));
          wake_regular = true;
        } else {
          fast_queue_.push_back(std::move(token));
          if (worker_count_ >= 2) {
            if (fast_worker_waiting_) {
              wake_fast = true;
              wake_regular = fast_queue_.size() > 1;
            } else {
              wake_regular = true;
            }
          } else {
            wake_regular = true;
          }
        }
      } catch (...) {
        return false;
      }
    }
    if (wake_fast) {
      fast_cv_.notify_one();
    }
    if (wake_regular) {
      regular_cv_.notify_one();
    }
    return true;
  }

 private:
#if defined(__linux__)
  DeliveryPool() : owner_pid_(static_cast<long>(::getpid())) {}
#else
  DeliveryPool() = default;
#endif

  static void AtExit() noexcept { Instance().Shutdown(); }

  bool RegisterShutdownLocked() noexcept {
    if (!exit_registered_) {
      exit_registered_ = std::atexit(&DeliveryPool::AtExit) == 0;
    }
    return exit_registered_;
  }

  bool IsInheritedChild() const noexcept {
#if defined(__linux__)
    return static_cast<long>(::getpid()) != owner_pid_;
#else
    return false;
#endif
  }

  bool IsFastWorkerLocked(size_t index) const noexcept {
    return index == 0 && worker_count_ >= 2;
  }

  static void NameThread(size_t index) noexcept {
#if defined(__linux__)
    char name[16];
    std::snprintf(name, sizeof(name), "cyber-deliv-%zu", index);
    (void)pthread_setname_np(pthread_self(), name);
#else
    (void)index;
#endif
  }

  void Shutdown() noexcept {
    if (IsInheritedChild()) {
      return;
    }
    size_t self_index = static_cast<size_t>(-1);
    decltype(dedicated_) live;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      if (stopping_) {
        return;
      }
      stopping_ = true;
      live.swap(dedicated_);
      fast_queue_.clear();
      slow_queue_.clear();
      const auto self = std::this_thread::get_id();
      for (size_t i = 0; i < workers_.size(); ++i) {
        if (workers_[i].get_id() == self) {
          self_index = i;
          break;
        }
      }
    }
    fast_cv_.notify_all();
    regular_cv_.notify_all();
    // Never wait for callbacks while holding the pool lock.
    for (const auto& weak : live) {
      if (auto state = weak.lock()) state->Stop();
    }
    for (size_t i = 0; i < workers_.size(); ++i) {
      auto& worker = workers_[i];
      if (!worker.joinable() || i == self_index) {
        if (worker.joinable()) {
          try {
            worker.detach();
          } catch (...) {
          }
        }
        continue;
      }
      try {
        worker.join();
      } catch (...) {
      }
    }
    g_worker_count.store(0, std::memory_order_release);
  }

  void WorkerMain(size_t index) noexcept {
    NameThread(index);
    for (;;) {
      std::weak_ptr<DeliveryStateBase> token;
      {
        std::unique_lock<std::mutex> lk(mtx_);
        const bool fast_worker = IsFastWorkerLocked(index);
        if (fast_worker) {
          fast_worker_waiting_ = true;
          fast_cv_.wait(lk, [this] {
            return stopping_ || !fast_queue_.empty();
          });
          fast_worker_waiting_ = false;
        } else {
          regular_cv_.wait(lk, [this] {
            return stopping_ || !fast_queue_.empty() || !slow_queue_.empty();
          });
        }
        if (stopping_) {
          return;
        }
        bool pick_slow = false;
        if (!fast_worker) {
          if (!fast_queue_.empty() && !slow_queue_.empty()) {
            pick_slow = (fair_toggle_++ & 1u) != 0;
          } else {
            pick_slow = fast_queue_.empty();
          }
        }
        auto& queue = pick_slow ? slow_queue_ : fast_queue_;
        token = queue.front();
        queue.pop_front();
      }
      auto state = token.lock();
      if (!state) {
        continue;
      }
      try {
        state->ProcessOne(state);
      } catch (...) {
      }
    }
  }

  std::mutex mtx_;
  std::condition_variable fast_cv_;
  std::condition_variable regular_cv_;
  std::deque<std::weak_ptr<DeliveryStateBase>> fast_queue_;
  std::deque<std::weak_ptr<DeliveryStateBase>> slow_queue_;
  std::vector<std::thread> workers_;
  std::vector<std::weak_ptr<DeliveryStateBase>> dedicated_;
  bool exit_registered_ = false;
  size_t worker_count_ = 0;
  uint32_t fair_toggle_ = 0;
  bool fast_worker_waiting_ = false;
  bool started_ = false;
  bool stopping_ = false;
#if defined(__linux__)
  const long owner_pid_;
#endif
};

}  // namespace

bool SubscriptionDelivery::State::StartDedicated(
    const std::shared_ptr<State>& self) {
  std::unique_lock<base::RtMutex> lk(mtx);
  dedicated = StartCallbackThread([self] { self->RunDedicated(self); });
  worker_id = dedicated.get_id();
  worker_joined = false;
  cv.wait(lk, [this] { return worker_ready; });
  if (worker_error != 0) {
    std::fprintf(stderr, "CyberRT delivery thread setup failed (errno %d)\n",
                 worker_error);
    return false;
  }
  return true;
}

void SubscriptionDelivery::State::ExecuteItem(
    std::unique_ptr<Item> item, std::shared_ptr<Callback> cb,
    bool* invoked_out, uint64_t* elapsed_out) noexcept {
  const DeliveryOptions& o = opts;
  const int64_t dispatch_steady = SteadyNowNs();
  int64_t queue_ns_signed = dispatch_steady - item->ingress_steady_ns;
  if (queue_ns_signed < 0) {
    queue_ns_signed = 0;
  }
  const uint64_t queue_ns = static_cast<uint64_t>(queue_ns_signed);
  MaxField(&DeliveryStats::max_queue_ns, queue_ns);
  bool deliver = true;
  if (o.max_queue_age_ms > 0 && queue_ns >= MsToNs(o.max_queue_age_ms)) {
    IncField(&DeliveryStats::expired);
    deliver = false;
  }
  if (deliver && o.lifespan_ms > 0) {
    const uint64_t life = MsToNs(o.lifespan_ms);
    if (item->initial_age_ns >= life ||
        queue_ns >= life - item->initial_age_ns) {
      IncField(&DeliveryStats::expired);
      deliver = false;
    } else {
      uint64_t age = 0;
      const TtlStatus status =
          CheckTtl(o, item->info.send_time(), WallNowNs(), &age);
      if (status != TtlStatus::kOk) {
        IncTimeFail(status == TtlStatus::kInvalid);
        deliver = false;
      }
    }
  }

  bool invoked = false;
  uint64_t callback_elapsed = 0;
  if (deliver) {
    invoked = cb && *cb;
    callback_elapsed = Invoke(
        cb, item->size == 0 ? nullptr : item->buf.get(),
        item->size, item->info, item->ingress_steady_ns,
        o.trace_timing ? &item->timing : nullptr, std::move(item->raw),
        item->reused_raw);
  }
  cb.reset();
  RecycleItem(std::move(item));
  if (invoked_out) *invoked_out = invoked;
  if (elapsed_out) *elapsed_out = callback_elapsed;
}

void SubscriptionDelivery::State::RunDedicated(
    const std::shared_ptr<State>& self) {
  (void)self;
#if defined(__linux__)
  (void)pthread_setname_np(pthread_self(), "cyber-dedicated");
#endif
  const int error = ApplyCallbackThreadSettings(opts.worker_thread);
  std::unique_lock<base::RtMutex> lk(mtx);
  worker_error = error;
  worker_ready = true;
  cv.notify_all();
  while (error == 0 && accepting) {
    cv.wait(lk, [this] { return !accepting || !queue.empty(); });
    if (!accepting) break;
    // Drain directly under the already-held PI mutex: halves lock/unlock
    // operations from 4 to 2 per message and avoids active vector churn.
    std::unique_ptr<Item> item = std::move(queue.front());
    queue.pop_front();
    if (opts.trace_timing) item->timing.dequeued_ns = SteadyNowNs();
    bytes -= item->size;
    SyncPending();
    dedicated_active = true;
    std::shared_ptr<Callback> cb = callback;
    lk.unlock();

    ExecuteItem(std::move(item), std::move(cb));

    lk.lock();
    dedicated_active = false;
    if (!accepting) {
      cv.notify_all();
    }
  }
}

void SubscriptionDelivery::State::ProcessOne(
    const std::shared_ptr<DeliveryStateBase>& self) {
  State& s = *this;
  std::unique_ptr<Item> item;
  std::shared_ptr<Callback> cb;
  {
    std::lock_guard<base::RtMutex> lk(s.mtx);
    if (!s.accepting || s.queue.empty()) {
      s.scheduled = false;
      return;
    }
    item = std::move(s.queue.front());
    s.queue.pop_front();
    if (s.opts.trace_timing) item->timing.dequeued_ns = SteadyNowNs();
    s.bytes -= item->size;
    s.SyncPending();
    s.active.push_back(std::this_thread::get_id());
    cb = s.callback;
  }

  bool invoked = false;
  uint64_t callback_elapsed = 0;
  s.ExecuteItem(std::move(item), std::move(cb), &invoked, &callback_elapsed);

  bool requeue = false;
  bool slow_queue = false;
  {
    std::lock_guard<base::RtMutex> lk(s.mtx);
    s.RemoveSelfActiveLocked();
    if (s.opts.mode == DeliveryMode::kDedicated) {
      if (!s.accepting) s.cv.notify_all();
      return;
    }
    if (invoked) {
      s.UpdateSlowLocked(callback_elapsed);
    }
    if (!s.accepting || s.queue.empty()) {
      s.scheduled = false;
    } else {
      requeue = true;
      slow_queue = s.slow;
    }
    if (!s.accepting) {
      s.cv.notify_all();
    }
  }
  if (requeue) {
    s.EnqueueReady(self, slow_queue);
  }
}

bool SubscriptionDelivery::State::EnqueueReady(
    const std::shared_ptr<DeliveryStateBase>& self, bool slow_queue) {
  if (DeliveryPool::Instance().Enqueue(self, slow_queue)) {
    return true;
  }
  std::vector<std::unique_ptr<Item>> dropped;
  {
    std::lock_guard<base::RtMutex> lk(mtx);
    scheduled = false;
    if (!queue.empty()) {
      GlobalDeliveryStats().cancelled.fetch_add(queue.size(),
                                                std::memory_order_relaxed);
      if (stats) {
        stats->cancelled.fetch_add(queue.size(), std::memory_order_relaxed);
      }
      queue.drain_to(dropped);
      bytes = 0;
      SyncPending();
    }
    cv.notify_all();
  }
  return false;
}

std::shared_ptr<SubscriptionDelivery> SubscriptionDelivery::Create(
    const DeliveryOptions& options, SubscriptionDelivery::Callback callback) {
  if (!options.Valid() || !callback) {
    return nullptr;
  }
  try {
    DeliveryOptions effective = options;
    if (effective.mode == DeliveryMode::kAuto) {
      effective.mode = DeliveryMode::kIsolated;
    }
    if (effective.mode != DeliveryMode::kInline &&
        effective.mode != DeliveryMode::kDedicated &&
        !DeliveryPool::Instance().EnsureStarted()) {
      return nullptr;
    }
    auto state = std::make_shared<State>();
    state->opts = effective;
    state->stats = effective.stats;
    state->owned_raw = callback.target<OwnedRawCallback>() != nullptr;
    if (state->owned_raw) state->recycle_owner = state;
    state->callback = std::make_shared<Callback>(std::move(callback));
    state->queue.init(effective.capacity);
    state->active.reserve(4);
    auto result = std::shared_ptr<SubscriptionDelivery>(
        new SubscriptionDelivery(state));
    if (effective.mode == DeliveryMode::kDedicated &&
        (!state->StartDedicated(state) ||
         !DeliveryPool::Instance().TrackDedicated(state))) {
      return nullptr;
    }
    return result;
  } catch (...) {
    return nullptr;
  }
}

SubscriptionDelivery::SubscriptionDelivery(std::shared_ptr<State> state)
    : state_(std::move(state)) {}

SubscriptionDelivery::~SubscriptionDelivery() {
  auto st = state_;
  if (!st || st->InheritedDedicated()) {
    return;
  }
  {
    std::unique_lock<base::RtMutex> lk(st->mtx);
    if (!st->accepting) {
      // Stop() already released queued work and callback; a running invocation
      // owns its own State/callback and must not be waited on from here.
      lk.unlock();
      return;
    }
  }
  Stop();
}

int64_t SubscriptionDelivery::CurrentIngressNs() noexcept {
  return g_ingress_ns;
}

DeliveryTiming SubscriptionDelivery::CurrentTiming() noexcept {
  return g_timing ? *g_timing : DeliveryTiming{};
}

void SubscriptionDelivery::MarkParsed() noexcept {
  if (g_timing) g_timing->parsed_ns = SteadyNowNs();
}

size_t SubscriptionDelivery::WorkerCount() noexcept {
  return g_worker_count.load(std::memory_order_acquire);
}

DeliveryStatsSnapshot SubscriptionDelivery::GlobalStatsSnapshot() noexcept {
  const DeliveryStats& g = GlobalDeliveryStats();
  DeliveryStatsSnapshot snap;
  snap.received = g.received.load(std::memory_order_relaxed);
  snap.delivered = g.delivered.load(std::memory_order_relaxed);
  snap.overflow = g.overflow.load(std::memory_order_relaxed);
  snap.expired = g.expired.load(std::memory_order_relaxed);
  snap.dag_expired = g.dag_expired.load(std::memory_order_relaxed);
  snap.invalid_time = g.invalid_time.load(std::memory_order_relaxed);
  snap.oversize = g.oversize.load(std::memory_order_relaxed);
  snap.cancelled = g.cancelled.load(std::memory_order_relaxed);
  snap.exceptions = g.exceptions.load(std::memory_order_relaxed);
  return snap;
}

void SubscriptionDelivery::Submit(const void* data, size_t size,
                                  const MessageInfo& info) {
  const int64_t ingress_ns = SteadyNowNs();
  auto st = state_;
  State& s = *st;
  const DeliveryOptions& o = s.opts;
  const int ingress_cpu = o.trace_timing ? CurrentCpu() : -1;
  s.IncField(&DeliveryStats::received);
  if (size > 0 && data == nullptr) {
    s.IncField(&DeliveryStats::cancelled);
    return;
  }
  if (!s.accepting_fast.load(std::memory_order_acquire) ||
      s.InheritedDedicated()) {
    s.IncField(&DeliveryStats::cancelled);
    return;
  }
  if (o.mode == DeliveryMode::kInline) {
    if (o.lifespan_ms > 0) {
      uint64_t age = 0;
      const TtlStatus status =
          CheckTtl(o, info.send_time(), WallNowNs(), &age);
      if (status != TtlStatus::kOk) {
        std::lock_guard<base::RtMutex> lk(s.mtx);
        if (!s.accepting) {
          s.IncField(&DeliveryStats::cancelled);
        } else {
          s.IncTimeFail(status == TtlStatus::kInvalid);
        }
        return;
      }
    }
    std::shared_ptr<Callback> cb;
    {
      std::lock_guard<base::RtMutex> lk(s.mtx);
      if (!s.accepting) {
        s.IncField(&DeliveryStats::cancelled);
        return;
      }
      try {
        s.active.push_back(std::this_thread::get_id());
      } catch (...) {
        s.IncField(&DeliveryStats::cancelled);
        return;
      }
      cb = s.callback;
    }
    DeliveryTiming timing;
    if (o.trace_timing) {
      timing.ingress_ns = ingress_ns;
      timing.ingress_cpu = ingress_cpu;
      timing.ingress_tid = CurrentTid();
    }
    (void)s.Invoke(cb, data, size, info, ingress_ns,
                   o.trace_timing ? &timing : nullptr);
    cb.reset();
    {
      std::lock_guard<base::RtMutex> lk(s.mtx);
      s.RemoveSelfActiveLocked();
      if (!s.accepting) {
        s.cv.notify_all();
      }
    }
    return;
  }

  if (size > o.max_bytes) {
    std::lock_guard<base::RtMutex> lk(s.mtx);
    if (!s.accepting) {
      s.IncField(&DeliveryStats::cancelled);
    } else {
      s.IncField(&DeliveryStats::oversize);
    }
    return;
  }
  uint64_t initial_age = 0;
  if (o.lifespan_ms > 0) {
    const TtlStatus status =
        CheckTtl(o, info.send_time(), WallNowNs(), &initial_age);
    if (status != TtlStatus::kOk) {
      std::lock_guard<base::RtMutex> lk(s.mtx);
      if (!s.accepting) {
        s.IncField(&DeliveryStats::cancelled);
      } else {
        s.IncTimeFail(status == TtlStatus::kInvalid);
      }
      return;
    }
  }

  // Allocate/reuse buffer and copy payload completely outside s.mtx.
  auto item = s.AcquireItem();
  const bool copy_raw = s.owned_raw && size != 0;
  if (!item || !(copy_raw ? s.CopyRaw(item.get(), data, size)
                          : item->CopyFrom(data, size))) {
    std::lock_guard<base::RtMutex> lk(s.mtx);
    if (!s.accepting) {
      s.IncField(&DeliveryStats::cancelled);
    } else {
      s.IncField(&DeliveryStats::oversize);
    }
    return;
  }
  if (o.trace_timing) {
    item->timing = DeliveryTiming{};
    item->timing.ingress_ns = ingress_ns;
    item->timing.ingress_cpu = ingress_cpu;
    item->timing.ingress_tid = CurrentTid();
    item->timing.copied_ns = SteadyNowNs();
  }
  item->info = info;
  item->ingress_steady_ns = ingress_ns;
  item->initial_age_ns = initial_age;

  std::shared_ptr<DeliveryStateBase> base;
  std::unique_ptr<State::Item> evicted_head;
  bool need_schedule = false;
  bool slow_queue = false;
  {
    std::unique_lock<base::RtMutex> lk(s.mtx);
    if (!s.accepting) {
      s.IncField(&DeliveryStats::cancelled);
      return;
    }
    if (o.mode == DeliveryMode::kLatest) {
      while (!s.queue.empty()) {
        auto old_item = std::move(s.queue.front());
        s.queue.pop_front();
        s.IncField(&DeliveryStats::overflow);
        old_item->next_evicted = std::move(evicted_head);
        evicted_head = std::move(old_item);
      }
      s.bytes = 0;
    } else {
      while (!s.queue.empty() &&
             (static_cast<uint64_t>(s.queue.size()) + 1 > o.capacity ||
              s.bytes + size > o.max_bytes)) {
        auto old_item = std::move(s.queue.front());
        s.queue.pop_front();
        s.bytes -= old_item->size;
        s.IncField(&DeliveryStats::overflow);
        old_item->next_evicted = std::move(evicted_head);
        evicted_head = std::move(old_item);
      }
    }
    try {
      s.queue.push_back(std::move(item));
    } catch (...) {
      s.IncField(&DeliveryStats::overflow);
      return;
    }
    if (o.trace_timing) s.queue.back()->timing.enqueued_ns = SteadyNowNs();
    s.bytes += size;
    s.SyncPending();
    if (o.mode == DeliveryMode::kDedicated) {
      need_schedule = s.queue.size() == 1;
    } else if (!s.scheduled) {
      s.scheduled = true;
      need_schedule = true;
      slow_queue = s.slow;
      base = st;
    }
  }
  bool enqueue_ok = true;
  if (need_schedule) {
    if (o.mode == DeliveryMode::kDedicated) {
      s.cv.notify_one();
    } else {
      enqueue_ok = s.EnqueueReady(base, slow_queue);
    }
  }
  if (enqueue_ok) {
    while (evicted_head) {
      auto next = std::move(evicted_head->next_evicted);
      s.RecycleItem(std::move(evicted_head));
      evicted_head = std::move(next);
    }
  }
}

void SubscriptionDelivery::Stop() {
  auto st = state_;
  st->Stop();
}

void SubscriptionDelivery::State::Stop() {
  // A forked child has no copy of the parent's worker. Neither its mutex
  // nor its thread object can safely be waited on in the child.
  if (InheritedDedicated()) return;
  State& s = *this;
  std::shared_ptr<Callback> released;
  std::vector<std::unique_ptr<State::Item>> dropped;
  bool owns_release = false;
  std::thread joiner;
  const auto caller = std::this_thread::get_id();
  std::unique_lock<base::RtMutex> lk(s.mtx);
  if (s.releasing_id == caller) return;  // capture destructor re-entered Stop
  if (s.accepting) {
    s.accepting = false;
    s.accepting_fast.store(false, std::memory_order_release);
    if (!s.queue.empty()) {
      GlobalDeliveryStats().cancelled.fetch_add(s.queue.size(),
                                                std::memory_order_relaxed);
      if (s.stats) {
        s.stats->cancelled.fetch_add(s.queue.size(),
                                     std::memory_order_relaxed);
      }
      s.queue.drain_to(dropped);
      s.bytes = 0;
      s.SyncPending();
    }
    s.scheduled = false;
  }
  if (s.callback) {
    std::swap(released, s.callback);
    s.releasing_id = caller;
    owns_release = true;
  }
  s.cv.notify_all();
  const bool self_active = s.IsSelfActiveLocked() || s.worker_id == caller;
  if (s.dedicated.joinable() && !self_active) {
    joiner = std::move(s.dedicated);
  }
  lk.unlock();
  dropped.clear();
  s.DrainPool();
  released.reset();
  if (owns_release) {
    std::lock_guard<base::RtMutex> release_lock(s.mtx);
    s.releasing_id = {};
    s.callback_released = true;
    s.cv.notify_all();
  }
  if (joiner.joinable()) {
    joiner.join();
    std::lock_guard<base::RtMutex> join_lock(s.mtx);
    s.worker_joined = true;
    s.worker_id = {};
    s.cv.notify_all();
  }
  if (self_active) return;
  lk.lock();
  s.cv.wait(lk, [&s] {
    return s.active.empty() && !s.dedicated_active && s.callback_released &&
           s.worker_joined;
  });
}

}  // namespace transport
}  // namespace cyber
}  // namespace apollo
