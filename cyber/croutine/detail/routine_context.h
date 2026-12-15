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

#ifndef CYBER_CROUTINE_ROUTINE_CONTEXT_H_
#define CYBER_CROUTINE_ROUTINE_CONTEXT_H_

#include <cstddef>
#include <cstdlib>
#include <cstring>

#include "cyber/common/log.h"

extern "C" {
extern void ctx_swap(void**, void**) asm("ctx_swap");
};

namespace apollo {
namespace cyber {
namespace croutine {

// CyberRT V11: default coroutine stack reduced from 2 MB to 256 KB with
// mmap + mprotect(PROT_NONE) guard page; configurable via
// CYBER_CROUTINE_STACK_SIZE_KB (64..8192).
constexpr size_t STACK_SIZE = 256 * 1024;
#if defined __aarch64__
constexpr size_t REGISTERS_SIZE = 160;
#else
constexpr size_t REGISTERS_SIZE = 56;
#endif

typedef void (*func)(void*);

size_t ResolveDefaultStackSize();

struct RoutineContext {
  RoutineContext();
  explicit RoutineContext(size_t requested_stack_size);
  ~RoutineContext();

  RoutineContext(const RoutineContext&) = delete;
  RoutineContext& operator=(const RoutineContext&) = delete;

  char* stack = nullptr;
  char* sp = nullptr;
  size_t stack_size = 0;
  void* mmap_base = nullptr;
  size_t mmap_size = 0;
  bool has_guard_page = false;
#if defined __aarch64__
} __attribute__((aligned(16)));
#else
};
#endif

void MakeContext(const func& f1, const void* arg, RoutineContext* ctx);

inline void SwapContext(char** src_sp, char** dest_sp) {
  ctx_swap(reinterpret_cast<void**>(src_sp), reinterpret_cast<void**>(dest_sp));
}

}  // namespace croutine
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_CROUTINE_ROUTINE_CONTEXT_H_
