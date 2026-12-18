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
  }
}

std::pair<LOCK_QUEUE*, MULTI_PRIO_QUEUE*> ClassicContext::GetGroupTables(
    const std::string& group_name) {
  {
    std::shared_lock<std::shared_mutex> lk(group_table_mutex_);
    auto locks_it = rq_locks_.find(group_name);
    auto cr_it = cr_group_.find(group_name);
    if (locks_it != rq_locks_.end() && cr_it != cr_group_.end()) {
      return {&locks_it->second, &cr_it->second};
    }
  }
  std::unique_lock<std::shared_mutex> lk(group_table_mutex_);
  return {&rq_locks_.try_emplace(group_name).first->second,
          &cr_group_.try_emplace(group_name).first->second};
}

void ClassicContext::Enqueue(const std::shared_ptr<CRoutine>& cr) {
  auto [locks, croutines] = GetGroupTables(cr->group_name());
  auto prio = cr->priority();
  WriteLockGuard<AtomicRWLock> lk(locks->at(prio));
  croutines->at(prio).emplace_back(cr);
}

std::shared_ptr<CRoutine> ClassicContext::NextRoutine() {
  if (cyber_unlikely(stop_.load())) {
    return nullptr;
  }

  for (int i = MAX_PRIO - 1; i >= 0; --i) {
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
  MutexWrapper* mtx = nullptr;
  CvWrapper* cw = nullptr;
  int* cnt = nullptr;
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
  auto crid = cr->id();
  auto [locks, croutines] = GetGroupTables(grp);
  WriteLockGuard<AtomicRWLock> lk(locks->at(prio));
  auto& croutine_queue = croutines->at(prio);
  for (auto it = croutine_queue.begin(); it != croutine_queue.end(); ++it) {
    if ((*it)->id() == crid) {
      auto cr = *it;
      cr->Stop();
      while (!cr->Acquire()) {
        std::this_thread::sleep_for(std::chrono::microseconds(1));
        AINFO_EVERY(1000) << "waiting for task " << cr->name() << " completion";
      }
      croutine_queue.erase(it);
      cr->Release();
      return true;
    }
  }
  return false;
}

}  // namespace scheduler
}  // namespace cyber
}  // namespace apollo
