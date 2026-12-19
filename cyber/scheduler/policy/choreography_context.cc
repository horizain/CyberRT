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

#include "cyber/scheduler/policy/choreography_context.h"

#include <algorithm>

#include "cyber/common/types.h"

namespace apollo {
namespace cyber {
namespace scheduler {

using apollo::cyber::base::ReadLockGuard;
using apollo::cyber::base::WriteLockGuard;

std::shared_ptr<CRoutine> ChoreographyContext::NextRoutine() {
  if (cyber_unlikely(stop_.load(std::memory_order_acquire))) {
    return nullptr;
  }

  // One processor owns this context. Only notifications arriving after the
  // start of this scan require another pass before parking.
  observed_ = generation_.load(std::memory_order_acquire);
  BeginScan();
  ReadLockGuard<AtomicRWLock> lock(rq_lk_);
  for (auto& [priority, queue] : cr_queue_) {
    if (auto cr = PickReady(queue.routines, queue.next)) {
      return cr;
    }
  }
  return nullptr;
}

bool ChoreographyContext::Enqueue(const std::shared_ptr<CRoutine>& cr) {
  {
    WriteLockGuard<AtomicRWLock> lock(rq_lk_);
    cr_queue_[cr->priority()].routines.emplace_back(cr);
  }
  Notify();
  return true;
}

void ChoreographyContext::Notify() {
  {
    std::lock_guard<std::mutex> lk(mtx_wq_);
    generation_.fetch_add(1, std::memory_order_release);
    if (!waiting_) return;
    waiting_ = false;
  }
  cv_wq_.notify_one();
}

void ChoreographyContext::Wait() {
  std::unique_lock<std::mutex> lk(mtx_wq_);
  waiting_ = true;
  cv_wq_.wait_until(lk, WaitDeadline(), [&] {
    return IsStopped() ||
           generation_.load(std::memory_order_relaxed) != observed_;
  });
  waiting_ = false;
  observed_ = generation_.load(std::memory_order_relaxed);
}

void ChoreographyContext::Shutdown() {
  {
    std::lock_guard<std::mutex> lk(mtx_wq_);
    stop_.store(true, std::memory_order_release);
  }
  cv_wq_.notify_all();
}

bool ChoreographyContext::RemoveCRoutine(uint64_t crid) {
  std::shared_ptr<CRoutine> target;
  {
    WriteLockGuard<AtomicRWLock> lock(rq_lk_);
    for (auto it = cr_queue_.begin(); it != cr_queue_.end(); ++it) {
      auto& queue = it->second;
      auto& routines = queue.routines;
      auto pos =
          std::find_if(routines.begin(), routines.end(),
                       [crid](const auto& cr) { return cr->id() == crid; });
      if (pos == routines.end()) continue;
      target = *pos;
      target->Stop();
      if (static_cast<size_t>(pos - routines.begin()) < queue.next) {
        --queue.next;
      }
      routines.erase(pos);
      if (queue.next >= routines.size()) queue.next = 0;
      if (routines.empty()) cr_queue_.erase(it);
      break;
    }
  }
  if (!target) return false;
  // The running routine can enqueue on this same context before it yields.
  while (!target->Acquire()) {
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
    AINFO_EVERY(1000) << "waiting for task " << target->name() << " completion";
  }
  target->Release();
  return true;
}
}  // namespace scheduler
}  // namespace cyber
}  // namespace apollo
