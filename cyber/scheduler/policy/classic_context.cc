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

#include "cyber/scheduler/policy/classic_context.h"

#include <algorithm>
#include <limits>

namespace apollo {
namespace cyber {
namespace scheduler {

using apollo::cyber::base::AtomicRWLock;
using apollo::cyber::base::ReadLockGuard;
using apollo::cyber::base::WriteLockGuard;
using apollo::cyber::croutine::CRoutine;

alignas(CACHELINE_SIZE) GRP_WQ_MUTEX ClassicContext::mtx_wq_;
alignas(CACHELINE_SIZE) GRP_WQ_CV ClassicContext::cv_wq_;
alignas(CACHELINE_SIZE) RQ_LOCK_GROUP ClassicContext::rq_locks_;
alignas(CACHELINE_SIZE) CR_GROUP ClassicContext::cr_group_;
alignas(CACHELINE_SIZE) NOTIFY_GRP ClassicContext::notify_grp_;
std::shared_mutex ClassicContext::group_table_mutex_;
std::unordered_map<std::string, ClassicContext::QueueState>
    ClassicContext::queue_states_;

ClassicContext::ClassicContext() { InitGroup(DEFAULT_GROUP_NAME); }

ClassicContext::ClassicContext(const std::string& group_name) {
  InitGroup(group_name);
}

void ClassicContext::InitGroup(const std::string& group_name) {
  {
    std::unique_lock<std::shared_mutex> lk(group_table_mutex_);
    multi_pri_rq_ = &cr_group_.try_emplace(group_name).first->second;
    lq_ = &rq_locks_.try_emplace(group_name).first->second;
    mtx_wrapper_ = &mtx_wq_.try_emplace(group_name).first->second;
    cw_ = &cv_wq_.try_emplace(group_name).first->second;
    notify_cnt_ = &notify_grp_.try_emplace(group_name, 0).first->second;
    state_ = &queue_states_.try_emplace(group_name).first->second;
  }
}

ClassicContext::GroupTables ClassicContext::GetGroupTables(
    const std::string& group_name) {
  {
    std::shared_lock<std::shared_mutex> lk(group_table_mutex_);
    auto locks_it = rq_locks_.find(group_name);
    auto cr_it = cr_group_.find(group_name);
    auto state_it = queue_states_.find(group_name);
    if (locks_it != rq_locks_.end() && cr_it != cr_group_.end() &&
        state_it != queue_states_.end()) {
      return {&locks_it->second, &cr_it->second, &state_it->second};
    }
  }
  std::unique_lock<std::shared_mutex> lk(group_table_mutex_);
  return {&rq_locks_.try_emplace(group_name).first->second,
          &cr_group_.try_emplace(group_name).first->second,
          &queue_states_.try_emplace(group_name).first->second};
}

void ClassicContext::Enqueue(const std::shared_ptr<CRoutine>& cr) {
  auto tables = GetGroupTables(cr->group_name());
  auto prio = cr->priority();
  if (cyber_unlikely(prio >= MAX_PRIO)) {
    AWARN << cr->name() << " priority " << prio << " >= MAX_PRIO(" << MAX_PRIO
          << "), clamping to " << (MAX_PRIO - 1);
    prio = MAX_PRIO - 1;
    cr->set_priority(prio);
  }
  {
    WriteLockGuard<AtomicRWLock> lk(tables.locks->at(prio));
    tables.croutines->at(prio).emplace_back(cr);
    tables.state->mask.fetch_or(1U << prio, std::memory_order_release);
  }
  Notify(cr->group_name());
}

std::shared_ptr<CRoutine> ClassicContext::NextRoutine() {
  if (cyber_unlikely(stop_.load(std::memory_order_acquire))) {
    return nullptr;
  }

  scan_generation_ = cw_->generation.load(std::memory_order_acquire);
  BeginScan();
  uint32_t mask = state_->mask.load(std::memory_order_acquire);
  while (mask != 0U) {
    const int i = 31 - __builtin_clz(mask);
    mask &= ~(1U << i);
    if (cyber_unlikely(i >= static_cast<int>(MAX_PRIO))) {
      continue;
    }
    std::shared_ptr<CRoutine> ready;
    {
      ReadLockGuard<AtomicRWLock> lk(lq_->at(i));
      const auto& queue = multi_pri_rq_->at(i);
      const auto size = queue.size();
      if (size == 0) continue;
      // Reserve different starting positions for concurrent workers. Fix up
      // a skip or wrap only if nobody else has advanced the cursor since.
      auto& cursor = state_->next[i];
      const auto ticket =
          size == 1 ? 0 : cursor.fetch_add(1, std::memory_order_relaxed);
      auto next = ticket < size ? ticket : ticket % size;
      ready = PickReady(queue, next);
      if (size > 1 && ticket + 1 != next) {
        auto expected = ticket + 1;
        cursor.compare_exchange_strong(expected, next,
                                       std::memory_order_relaxed);
      }
      if (!ready) continue;
    }
    // A timed waiter taking other work may be the only worker that saw a
    // pending timer. Hand it off only when actually leaving to run work.
    if (relay_timer_) {
      relay_timer_ = false;
      OnSleep();
    }
    return ready;
  }

  scanned_ = true;
  return nullptr;
}

void ClassicContext::Wait() {
  std::unique_lock<std::mutex> lk(mtx_wrapper_->Mutex());
  if (stop_.load()) return;

  // A completed scan covers the entire previous burst. A notification during
  // the scan must still force a retry, even if a peer has consumed its count.
  // A standalone Wait (without a scan) still consumes one notification.
  const auto generation = cw_->generation.load(std::memory_order_relaxed);
  if (scanned_) {
    scanned_ = false;
    *notify_cnt_ = 0;
    if (generation != scan_generation_) {
      relay_timer_ = cw_->waiters > 0 && next_wake_ != Clock::time_point::max();
      return;
    }
  }
  ++cw_->waiters;
  const bool notified = cw_->Cv().wait_until(lk, WaitDeadline(), [&] {
    return stop_.load() || *notify_cnt_ > 0 ||
           cw_->generation.load(std::memory_order_relaxed) != generation;
  });
  --cw_->waiters;
  relay_timer_ = cw_->waiters > 0 && next_wake_ != Clock::time_point::max() &&
                 (notified || multiple_sleepers_);
  if (!stop_.load() && *notify_cnt_ > 0) --*notify_cnt_;
}

void ClassicContext::OnSleep() {
  // Publish after Release. A concurrent scan may have skipped the acquired
  // routine, and a parked worker may still be waiting on a later deadline.
  {
    std::lock_guard<std::mutex> lk(mtx_wrapper_->Mutex());
    cw_->generation.fetch_add(1, std::memory_order_release);
    if (!cw_->waiters) return;
  }
  cw_->Cv().notify_one();
}

void ClassicContext::Shutdown() {
  {
    std::lock_guard<std::mutex> lk(mtx_wrapper_->Mutex());
    stop_.store(true);
    // A departing worker may have been the only one timing a sleeper.
    cw_->generation.fetch_add(1, std::memory_order_release);
  }
  cw_->Cv().notify_all();
}

void ClassicContext::Notify(const std::string& group_name) {
  // Small fixed 4-slot thread-local cache eliminates shared_mutex + triple
  // unordered_map lookup on the hot wake path while avoiding thrashing when
  // a thread notifies multiple groups. Static maps are append-only (never
  // erased), so node pointers remain valid across rehashes.
  struct NotifyCacheEntry {
    std::string group_name;
    MutexWrapper* mtx = nullptr;
    GroupCv* cw = nullptr;
    int* cnt = nullptr;
  };
  constexpr size_t kTlsCacheSlots = 4;
  struct NotifyCache {
    NotifyCacheEntry slots[kTlsCacheSlots];
    size_t next_evict = 0;
  };
  thread_local NotifyCache tls_cache;

  MutexWrapper* mtx = nullptr;
  GroupCv* cw = nullptr;
  int* cnt = nullptr;
  for (size_t i = 0; i < kTlsCacheSlots; ++i) {
    if (tls_cache.slots[i].cnt != nullptr &&
        tls_cache.slots[i].group_name == group_name) {
      mtx = tls_cache.slots[i].mtx;
      cw = tls_cache.slots[i].cw;
      cnt = tls_cache.slots[i].cnt;
      break;
    }
  }
  if (cnt == nullptr) {
    {
      std::shared_lock<std::shared_mutex> lk(group_table_mutex_);
      auto mtx_it = mtx_wq_.find(group_name);
      auto cv_it = cv_wq_.find(group_name);
      auto cnt_it = notify_grp_.find(group_name);
      if (mtx_it != mtx_wq_.end() && cv_it != cv_wq_.end() &&
          cnt_it != notify_grp_.end()) {
        mtx = &mtx_it->second;
        cw = &cv_it->second;
        cnt = &cnt_it->second;
      }
    }
    if (cnt == nullptr) {
      std::unique_lock<std::shared_mutex> lk(group_table_mutex_);
      mtx = &mtx_wq_.try_emplace(group_name).first->second;
      cw = &cv_wq_.try_emplace(group_name).first->second;
      cnt = &notify_grp_.try_emplace(group_name, 0).first->second;
    }
    auto& slot = tls_cache.slots[tls_cache.next_evict % kTlsCacheSlots];
    ++tls_cache.next_evict;
    slot.group_name = group_name;
    slot.mtx = mtx;
    slot.cw = cw;
    slot.cnt = cnt;
  }
  {
    std::lock_guard<std::mutex> lk(mtx->Mutex());
    cw->generation.fetch_add(1, std::memory_order_release);
    if (*cnt < std::numeric_limits<int>::max()) {
      ++(*cnt);
    }
    if (*cnt > cw->waiters) return;
  }
  cw->Cv().notify_one();
}

bool ClassicContext::RemoveCRoutine(const std::shared_ptr<CRoutine>& cr) {
  auto grp = cr->group_name();
  auto prio = cr->priority();
  if (cyber_unlikely(prio >= MAX_PRIO)) {
    return false;
  }
  auto crid = cr->id();
  auto tables = GetGroupTables(grp);
  std::shared_ptr<CRoutine> target;
  {
    WriteLockGuard<AtomicRWLock> lk(tables.locks->at(prio));
    auto& queue = tables.croutines->at(prio);
    auto it =
        std::find_if(queue.begin(), queue.end(),
                     [crid](const auto& task) { return task->id() == crid; });
    if (it == queue.end()) return false;
    target = *it;
    target->Stop();
    auto& cursor = tables.state->next[prio];
    auto next = cursor.load(std::memory_order_relaxed);
    if (static_cast<size_t>(it - queue.begin()) < next) --next;
    queue.erase(it);
    cursor.store(next < queue.size() ? next : 0, std::memory_order_relaxed);
    if (queue.empty()) {
      tables.state->mask.fetch_and(~(1U << prio), std::memory_order_release);
    }
  }
  // An executing task may enqueue a peer before yielding. Never wait for
  // its stack while holding the queue lock needed by that enqueue.
  while (!target->Acquire()) {
    std::this_thread::sleep_for(std::chrono::microseconds(1));
    AINFO_EVERY(1000) << "waiting for task " << target->name() << " completion";
  }
  target->Release();
  return true;
}

}  // namespace scheduler
}  // namespace cyber
}  // namespace apollo
