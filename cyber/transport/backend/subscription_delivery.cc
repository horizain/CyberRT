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

#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <memory>
#include <mutex>
#include <thread>
#include <utility>
#include <vector>

#if defined(__linux__)
#include <pthread.h>
#include <unistd.h>
#endif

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
std::atomic<size_t> g_worker_count{0};

struct IngressScope {
  int64_t saved;

  explicit IngressScope(int64_t ingress_ns) noexcept : saved(g_ingress_ns) {
    g_ingress_ns = ingress_ns;
  }

  ~IngressScope() { g_ingress_ns = saved; }
};

struct DeliveryStateBase {
  virtual ~DeliveryStateBase() = default;
  virtual void ProcessOne(
      const std::shared_ptr<DeliveryStateBase>& self) = 0;
};

}  // namespace

struct SubscriptionDelivery::State : DeliveryStateBase {
  struct Item {
    std::vector<uint8_t> payload;
    MessageInfo info;
    int64_t ingress_steady_ns = 0;
    uint64_t initial_age_ns = 0;
  };

  DeliveryOptions opts;
  std::shared_ptr<Callback> callback;
  std::shared_ptr<DeliveryStats> stats;
  std::mutex mtx;
  std::condition_variable cv;
  std::deque<std::unique_ptr<Item>> queue;
  size_t bytes = 0;
  bool accepting = true;
  bool scheduled = false;
  int slow_score = 0;
  bool slow = false;
  std::vector<std::thread::id> active;

  void IncField(std::atomic<uint64_t> DeliveryStats::* field) noexcept {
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
                  int64_t ingress_ns) noexcept {
    const int64_t start = SteadyNowNs();
    bool ok = true;
    if (cb && *cb) {
      IngressScope ingress_scope(ingress_ns);
      try {
        (*cb)(data, size, info);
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

  void ProcessOne(const std::shared_ptr<DeliveryStateBase>& self) override;
  void EnqueueReady(const std::shared_ptr<DeliveryStateBase>& self,
                    bool slow_queue);
};

namespace {

class DeliveryPool {
 public:
  static DeliveryPool& Instance() {
    static DeliveryPool* pool = new DeliveryPool();
    return *pool;
  }

  bool EnsureStarted() noexcept {
    if (IsInheritedChild()) {
      return false;
    }
    std::lock_guard<std::mutex> lk(mtx_);
    if (stopping_) {
      return false;
    }
    if (started_) {
      return worker_count_ > 0;
    }
    started_ = true;
    if (std::atexit(&DeliveryPool::AtExit) != 0) {
      worker_count_ = 0;
      g_worker_count.store(0, std::memory_order_release);
      return false;
    }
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
    {
      std::lock_guard<std::mutex> lk(mtx_);
      if (!started_ || worker_count_ == 0 || stopping_) {
        return false;
      }
      try {
        std::weak_ptr<DeliveryStateBase> token(state);
        if (slow) {
          slow_queue_.push_back(std::move(token));
        } else {
          fast_queue_.push_back(std::move(token));
        }
      } catch (...) {
        return false;
      }
    }
    if (!slow) {
      fast_cv_.notify_one();
    }
    regular_cv_.notify_one();
    return true;
  }

 private:
#if defined(__linux__)
  DeliveryPool() : owner_pid_(static_cast<long>(::getpid())) {}
#else
  DeliveryPool() = default;
#endif

  static void AtExit() noexcept { Instance().Shutdown(); }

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
    {
      std::lock_guard<std::mutex> lk(mtx_);
      if (stopping_) {
        return;
      }
      stopping_ = true;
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
          fast_cv_.wait(lk, [this] {
            return stopping_ || !fast_queue_.empty();
          });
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
  size_t worker_count_ = 0;
  uint32_t fair_toggle_ = 0;
  bool started_ = false;
  bool stopping_ = false;
#if defined(__linux__)
  const long owner_pid_;
#endif
};

}  // namespace

void SubscriptionDelivery::State::ProcessOne(
    const std::shared_ptr<DeliveryStateBase>& self) {
  State& s = *this;
  std::unique_ptr<Item> item;
  std::shared_ptr<Callback> cb;
  {
    std::lock_guard<std::mutex> lk(s.mtx);
    if (!s.accepting || s.queue.empty()) {
      s.scheduled = false;
      return;
    }
    item = std::move(s.queue.front());
    s.queue.pop_front();
    s.bytes -= item->payload.size();
    s.SyncPending();
    s.active.push_back(std::this_thread::get_id());
    cb = s.callback;
  }

  const DeliveryOptions& o = s.opts;
  const int64_t dispatch_steady = SteadyNowNs();
  int64_t queue_ns_signed = dispatch_steady - item->ingress_steady_ns;
  if (queue_ns_signed < 0) {
    queue_ns_signed = 0;
  }
  const uint64_t queue_ns = static_cast<uint64_t>(queue_ns_signed);
  s.MaxField(&DeliveryStats::max_queue_ns, queue_ns);
  bool deliver = true;
  if (o.max_queue_age_ms > 0 && queue_ns >= MsToNs(o.max_queue_age_ms)) {
    s.IncField(&DeliveryStats::expired);
    deliver = false;
  }
  if (deliver && o.lifespan_ms > 0) {
    const uint64_t life = MsToNs(o.lifespan_ms);
    if (item->initial_age_ns >= life ||
        queue_ns >= life - item->initial_age_ns) {
      s.IncField(&DeliveryStats::expired);
      deliver = false;
    } else {
      uint64_t age = 0;
      const TtlStatus status =
          CheckTtl(o, item->info.send_time(), WallNowNs(), &age);
      if (status != TtlStatus::kOk) {
        s.IncTimeFail(status == TtlStatus::kInvalid);
        deliver = false;
      }
    }
  }

  bool invoked = false;
  uint64_t callback_elapsed = 0;
  if (deliver) {
    invoked = cb && *cb;
    callback_elapsed = s.Invoke(
        cb, item->payload.empty() ? nullptr : item->payload.data(),
        item->payload.size(), item->info, item->ingress_steady_ns);
  }
  cb.reset();
  item.reset();

  bool requeue = false;
  bool slow_queue = false;
  {
    std::lock_guard<std::mutex> lk(s.mtx);
    s.RemoveSelfActiveLocked();
    if (invoked) {
      s.UpdateSlowLocked(callback_elapsed);
    }
    if (!s.accepting || s.queue.empty()) {
      s.scheduled = false;
    } else {
      requeue = true;
      slow_queue = s.slow;
    }
    s.cv.notify_all();
  }
  if (requeue) {
    s.EnqueueReady(self, slow_queue);
  }
}

void SubscriptionDelivery::State::EnqueueReady(
    const std::shared_ptr<DeliveryStateBase>& self, bool slow_queue) {
  if (DeliveryPool::Instance().Enqueue(self, slow_queue)) {
    return;
  }
  std::lock_guard<std::mutex> lk(mtx);
  scheduled = false;
  if (!queue.empty()) {
    if (stats) {
      stats->cancelled.fetch_add(queue.size(), std::memory_order_relaxed);
    }
    queue.clear();
    bytes = 0;
    SyncPending();
  }
  cv.notify_all();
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
        !DeliveryPool::Instance().EnsureStarted()) {
      return nullptr;
    }
    auto state = std::make_shared<State>();
    state->opts = effective;
    state->stats = effective.stats;
    state->callback = std::make_shared<Callback>(std::move(callback));
    state->active.reserve(4);
    return std::shared_ptr<SubscriptionDelivery>(
        new SubscriptionDelivery(std::move(state)));
  } catch (...) {
    return nullptr;
  }
}

SubscriptionDelivery::SubscriptionDelivery(std::shared_ptr<State> state)
    : state_(std::move(state)) {}

SubscriptionDelivery::~SubscriptionDelivery() {
  auto st = state_;
  if (!st) {
    return;
  }
  {
    std::unique_lock<std::mutex> lk(st->mtx);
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

size_t SubscriptionDelivery::WorkerCount() noexcept {
  return g_worker_count.load(std::memory_order_acquire);
}

void SubscriptionDelivery::Submit(const void* data, size_t size,
                                  const MessageInfo& info) {
  const int64_t ingress_ns = SteadyNowNs();
  auto st = state_;
  State& s = *st;
  const DeliveryOptions& o = s.opts;
  s.IncField(&DeliveryStats::received);
  if (size > 0 && data == nullptr) {
    s.IncField(&DeliveryStats::cancelled);
    return;
  }
  if (o.mode == DeliveryMode::kInline) {
    std::shared_ptr<Callback> cb;
    {
      std::lock_guard<std::mutex> lk(s.mtx);
      if (!s.accepting) {
        s.IncField(&DeliveryStats::cancelled);
        return;
      }
      if (o.lifespan_ms > 0) {
        uint64_t age = 0;
        const TtlStatus status =
            CheckTtl(o, info.send_time(), WallNowNs(), &age);
        if (status != TtlStatus::kOk) {
          s.IncTimeFail(status == TtlStatus::kInvalid);
          return;
        }
      }
      try {
        s.active.push_back(std::this_thread::get_id());
      } catch (...) {
        s.IncField(&DeliveryStats::cancelled);
        return;
      }
      cb = s.callback;
    }
    (void)s.Invoke(cb, data, size, info, ingress_ns);
    cb.reset();
    {
      std::lock_guard<std::mutex> lk(s.mtx);
      s.RemoveSelfActiveLocked();
      s.cv.notify_all();
    }
    return;
  }

  std::shared_ptr<DeliveryStateBase> base;
  bool need_schedule = false;
  bool slow_queue = false;
  {
    std::unique_lock<std::mutex> lk(s.mtx);
    if (!s.accepting) {
      s.IncField(&DeliveryStats::cancelled);
      return;
    }
    if (size > o.max_bytes) {
      s.IncField(&DeliveryStats::oversize);
      return;
    }
    uint64_t initial_age = 0;
    if (o.lifespan_ms > 0) {
      const TtlStatus status =
          CheckTtl(o, info.send_time(), WallNowNs(), &initial_age);
      if (status != TtlStatus::kOk) {
        s.IncTimeFail(status == TtlStatus::kInvalid);
        return;
      }
    }
    std::unique_ptr<State::Item> item;
    try {
      item = std::make_unique<State::Item>();
      item->payload.resize(size);
      if (size > 0) {
        std::memcpy(item->payload.data(), data, size);
      }
      item->info = info;
    } catch (...) {
      s.IncField(&DeliveryStats::oversize);
      return;
    }
    item->ingress_steady_ns = ingress_ns;
    item->initial_age_ns = initial_age;
    if (o.mode == DeliveryMode::kLatest) {
      if (!s.queue.empty() && s.stats) {
        s.stats->overflow.fetch_add(s.queue.size(), std::memory_order_relaxed);
      }
      s.queue.clear();
      s.bytes = 0;
    } else {
      while (!s.queue.empty() &&
             (static_cast<uint64_t>(s.queue.size()) + 1 > o.capacity ||
              s.bytes + size > o.max_bytes)) {
        s.bytes -= s.queue.front()->payload.size();
        s.queue.pop_front();
        s.IncField(&DeliveryStats::overflow);
      }
    }
    try {
      s.queue.push_back(std::move(item));
    } catch (...) {
      s.IncField(&DeliveryStats::overflow);
      return;
    }
    s.bytes += size;
    s.SyncPending();
    if (!s.scheduled) {
      s.scheduled = true;
      need_schedule = true;
      slow_queue = s.slow;
      base = st;
    }
  }
  if (need_schedule) {
    s.EnqueueReady(base, slow_queue);
  }
}

void SubscriptionDelivery::Stop() {
  auto st = state_;
  State& s = *st;
  std::shared_ptr<Callback> released;
  std::unique_lock<std::mutex> lk(s.mtx);
  if (s.accepting) {
    s.accepting = false;
    if (!s.queue.empty()) {
      if (s.stats) {
        s.stats->cancelled.fetch_add(s.queue.size(),
                                     std::memory_order_relaxed);
      }
      s.queue.clear();
      s.bytes = 0;
      s.SyncPending();
    }
    s.scheduled = false;
  }
  if (s.callback) {
    std::swap(released, s.callback);
  }
  s.cv.notify_all();
  const bool self_active = s.IsSelfActiveLocked();
  lk.unlock();
  released.reset();
  if (self_active) {
    return;
  }
  lk.lock();
  s.cv.wait(lk, [&s] { return s.active.empty(); });
}

}  // namespace transport
}  // namespace cyber
}  // namespace apollo
