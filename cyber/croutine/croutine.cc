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

#include "cyber/croutine/croutine.h"

#include <algorithm>
#include <utility>

#ifdef CYBER_CROUTINE_ASAN
#include <sanitizer/common_interface_defs.h>
#endif
#ifdef CYBER_CROUTINE_TSAN
#include <sanitizer/tsan_interface.h>
#endif

#include "cyber/base/concurrent_object_pool.h"
#include "cyber/common/global_data.h"
#include "cyber/common/log.h"
#include "cyber/croutine/detail/routine_context.h"

namespace apollo {
namespace cyber {
namespace croutine {

thread_local CRoutine *CRoutine::current_routine_ = nullptr;
thread_local char *CRoutine::main_stack_ = nullptr;

#if defined(__GNUC__) && !defined(__clang__) && __GNUC__ >= 8
#define CYBER_CROUTINE_NOIPA __attribute__((noinline, noipa))
#else
#define CYBER_CROUTINE_NOIPA __attribute__((noinline))
#endif

namespace {
#ifdef CYBER_CROUTINE_ASAN
thread_local const void *main_stack_bottom_ = nullptr;
thread_local size_t main_stack_size_ = 0;

// Runs on the routine stack after a switch so the TLS lookups happen on the
// worker thread that actually resumed the routine.
CYBER_CROUTINE_NOIPA void FinishFiberSwitch(void *fake_stack) {
  __sanitizer_finish_switch_fiber(fake_stack, &main_stack_bottom_,
                                  &main_stack_size_);
  asm volatile("" ::: "memory");
}

CYBER_CROUTINE_NOIPA void GetMainStackBounds(const void **bottom,
                                             size_t *size) {
  const void *b = main_stack_bottom_;
  size_t s = main_stack_size_;
  asm volatile("" : "+r"(b), "+r"(s) :: "memory");
  *bottom = b;
  *size = s;
}
#endif

std::shared_ptr<base::CCObjectPool<RoutineContext>> context_pool = nullptr;
std::once_flag pool_init_flag;

void CRoutineEntry(void *arg) {
#ifdef CYBER_CROUTINE_ASAN
  FinishFiberSwitch(nullptr);
#endif
  CRoutine *r = static_cast<CRoutine *>(arg);
  r->Run();
  CRoutine::Yield(RoutineState::FINISHED);
}
}  // namespace

CRoutine::CRoutine(const std::function<void()> &func) : func_(func) {
  std::call_once(pool_init_flag, [&]() {
    uint32_t routine_num = common::GlobalData::Instance()->ComponentNums();
    auto &global_conf = common::GlobalData::Instance()->Config();
    if (global_conf.has_scheduler_conf() &&
        global_conf.scheduler_conf().has_routine_num()) {
      routine_num =
          std::max(routine_num, global_conf.scheduler_conf().routine_num());
    }
    context_pool.reset(new base::CCObjectPool<RoutineContext>(routine_num));
  });

  context_ = context_pool->GetObject();
  if (context_ == nullptr) {
    AWARN << "Maximum routine context number exceeded! Please check "
             "[routine_num] in config file.";
    context_.reset(new RoutineContext());
  }

  MakeContext(CRoutineEntry, this, context_.get());
#ifdef CYBER_CROUTINE_TSAN
  tsan_fiber_ = __tsan_create_fiber(0);
#endif
  set_state(RoutineState::READY);
  updated_.test_and_set(std::memory_order_release);
}

CRoutine::~CRoutine() {
#ifdef CYBER_CROUTINE_TSAN
  if (tsan_fiber_ != nullptr) {
    __tsan_destroy_fiber(tsan_fiber_);
    tsan_fiber_ = nullptr;
  }
#endif
  context_ = nullptr;
}

// Resume may move the same suspended stack between scheduler workers.
// Resolve TLS in a fresh call: otherwise the compiler (or LTO/IPA) can hoist
// the thread pointer out of the coroutine loop and reuse it after a switch.
CYBER_CROUTINE_NOIPA CRoutine *CRoutine::GetCurrentRoutine() {
  CRoutine *routine = current_routine_;
  asm volatile("" : "+r"(routine) :: "memory");
  return routine;
}

CYBER_CROUTINE_NOIPA char **CRoutine::GetMainStack() {
  char **stack = &main_stack_;
  asm volatile("" : "+r"(stack) :: "memory");
  return stack;
}

#if defined(CYBER_CROUTINE_ASAN) || defined(CYBER_CROUTINE_TSAN)
CYBER_CROUTINE_NOIPA void CRoutine::YieldContext(bool finished) {
  char **routine_sp = GetStack();
  char **main_sp = GetMainStack();
#ifdef CYBER_CROUTINE_ASAN
  const void *bottom = nullptr;
  size_t size = 0;
  GetMainStackBounds(&bottom, &size);
  void *fake_stack = nullptr;
  if (finished) {
    __sanitizer_start_switch_fiber(nullptr, bottom, size);
  } else {
    __sanitizer_start_switch_fiber(&fake_stack, bottom, size);
  }
#else
  (void)finished;
#endif
#ifdef CYBER_CROUTINE_TSAN
  __tsan_switch_to_fiber(main_fiber_, 0);
#endif
  SwapContext(routine_sp, main_sp);
#ifdef CYBER_CROUTINE_ASAN
  FinishFiberSwitch(fake_stack);
#endif
}
#endif

#undef CYBER_CROUTINE_NOIPA

RoutineState CRoutine::Resume() {
  if (cyber_unlikely(force_stop_.load(std::memory_order_acquire))) {
    set_state(RoutineState::FINISHED);
    return state();
  }

  if (cyber_unlikely(state() != RoutineState::READY)) {
    AERROR << "Invalid Routine State!";
    return state();
  }

  current_routine_ = this;
#if defined(CYBER_CROUTINE_ASAN) || defined(CYBER_CROUTINE_TSAN)
  char **main_sp = GetMainStack();
  char **routine_sp = GetStack();
#endif
#ifdef CYBER_CROUTINE_ASAN
  void *fake_stack = nullptr;
  __sanitizer_start_switch_fiber(&fake_stack, context_->stack,
                                 context_->stack_size);
#endif
#ifdef CYBER_CROUTINE_TSAN
  main_fiber_ = __tsan_get_current_fiber();
  __tsan_switch_to_fiber(tsan_fiber_, 0);
#endif
#ifdef CYBER_CROUTINE_ASAN
  SwapContext(main_sp, routine_sp);
  __sanitizer_finish_switch_fiber(fake_stack, nullptr, nullptr);
#elif defined(CYBER_CROUTINE_TSAN)
  SwapContext(main_sp, routine_sp);
#else
  SwapContext(GetMainStack(), GetStack());
#endif
  current_routine_ = nullptr;
  return state();
}

void CRoutine::Stop() { force_stop_.store(true, std::memory_order_release); }

}  // namespace croutine
}  // namespace cyber
}  // namespace apollo
