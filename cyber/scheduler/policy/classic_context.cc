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

#include <limits>

namespace apollo {
namespace cyber {
namespace scheduler {

using apollo::cyber::base::AtomicRWLock;
using apollo::cyber::base::ReadLockGuard;
using apollo::cyber::base::WriteLockGuard;
using apollo::cyber::croutine::CRoutine;
using apollo::cyber::croutine::RoutineState;

alignas(CACHELINE_SIZE) GRP_WQ_MUTEX ClassicContext::mtx_wq_;
alignas(CACHELINE_SIZE) GRP_WQ_CV ClassicContext::cv_wq_;
alignas(CACHELINE_SIZE) RQ_LOCK_GROUP ClassicContext::rq_locks_;
alignas(CACHELINE_SIZE) CR_GROUP ClassicContext::cr_group_;
alignas(CACHELINE_SIZE) NOTIFY_GRP ClassicContext::notify_grp_;
std::shared_mutex ClassicContext::group_table_mutex_;
std::unordered_map<std::string, std::atomic<uint32_t>>
    ClassicContext::prio_mask_grp_;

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
    prio_mask_ = &prio_mask_grp_.try_emplace(group_name, 0U).first->second;
  }
}

ClassicContext::GroupTables ClassicContext::GetGroupTables(
    const std::string& group_name) {
  {
    std::shared_lock<std::shared_mutex> lk(group_table_mutex_);
    auto locks_it = rq_locks_.find(group_name);
    auto cr_it = cr_group_.find(group_name);
    auto mask_it = prio_mask_grp_.find(group_name);
    if (locks_it != rq_locks_.end() && cr_it != cr_group_.end() &&
        mask_it != prio_mask_grp_.end()) {
      return {&locks_it->second, &cr_it->second, &mask_it->second};
    }
  }
  std::unique_lock<std::shared_mutex> lk(group_table_mutex_);
  return {&rq_locks_.try_emplace(group_name).first->second,
          &cr_group_.try_emplace(group_name).first->second,
          &prio_mask_grp_.try_emplace(group_name, 0U).first->second};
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
  WriteLockGuard<AtomicRWLock> lk(tables.locks->at(prio));
  tables.croutines->at(prio).emplace_back(cr);
  tables.prio_mask->fetch_or(1U << prio, std::memory_order_release);
}

std::shared_ptr<CRoutine> ClassicContext::NextRoutine() {
  if (cyber_unlikely(stop_.load(std::memory_order_acquire))) {
    return nullptr;
  }

  uint32_t mask = prio_mask_->load(std::memory_order_acquire);
  while (mask != 0U) {
    const int i = 31 - __builtin_clz(mask);
    mask &= ~(1U << i);
    if (cyber_unlikely(i >= static_cast<int>(MAX_PRIO))) {
      continue;
    }
    ReadLockGuard<AtomicRWLock> lk(lq_->at(i));
    for (auto& cr : multi_pri_rq_->at(i)) {
      if (!cr->Acquire()) {
        continue;
      }

      if (cr->UpdateState() == RoutineState::READY) {
        return cr;
      }

      cr->Release();
    }
  }

  return nullptr;
}

void ClassicContext::Wait() {
  std::unique_lock<std::mutex> lk(mtx_wrapper_->Mutex());
  cw_->Cv().wait_for(lk, std::chrono::milliseconds(1000),
                     [&]() { return stop_.load() || *notify_cnt_ > 0; });
  if (stop_.load()) {
    return;
  }
  if (*notify_cnt_ > 0) {
    (*notify_cnt_)--;
  }
}

void ClassicContext::Shutdown() {
  {
    std::lock_guard<std::mutex> lk(mtx_wrapper_->Mutex());
    stop_.store(true);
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
    CvWrapper* cw = nullptr;
    int* cnt = nullptr;
  };
  constexpr size_t kTlsCacheSlots = 4;
  struct NotifyCache {
    NotifyCacheEntry slots[kTlsCacheSlots];
    size_t next_evict = 0;
  };
  thread_local NotifyCache tls_cache;

  MutexWrapper* mtx = nullptr;
  CvWrapper* cw = nullptr;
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
    if (*cnt < std::numeric_limits<int>::max()) {
      ++(*cnt);
    }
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
  WriteLockGuard<AtomicRWLock> lk(tables.locks->at(prio));
  auto& croutine_queue = tables.croutines->at(prio);
  for (auto it = croutine_queue.begin(); it != croutine_queue.end(); ++it) {
    if ((*it)->id() == crid) {
      auto target = *it;
      target->Stop();
      while (!target->Acquire()) {
        std::this_thread::sleep_for(std::chrono::microseconds(1));
        AINFO_EVERY(1000) << "waiting for task " << target->name()
                          << " completion";
      }
      croutine_queue.erase(it);
      if (croutine_queue.empty()) {
        tables.prio_mask->fetch_and(~(1U << prio), std::memory_order_release);
      }
      target->Release();
      return true;
    }
  }
  return false;
}

}  // namespace scheduler
}  // namespace cyber
}  // namespace apollo
