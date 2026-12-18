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

#include "cyber/croutine/detail/routine_context.h"

#include <sys/mman.h>
#include <unistd.h>

#ifdef CYBER_CROUTINE_ASAN
#include <sanitizer/asan_interface.h>
#endif

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <cstring>

namespace apollo {
namespace cyber {
namespace croutine {

namespace {

size_t GetPageSize() {
  static const size_t page_size = []() {
    long ps = sysconf(_SC_PAGESIZE);
    return ps > 0 ? static_cast<size_t>(ps) : 4096U;
  }();
  return page_size;
}

size_t AlignUp(size_t value, size_t alignment) {
  return (value + alignment - 1) & ~(alignment - 1);
}

constexpr size_t kMinStackKB = 64;
constexpr size_t kMaxStackKB = 8192;
constexpr size_t kMinStackSize = kMinStackKB * 1024;
constexpr size_t kMaxStackSize = kMaxStackKB * 1024;

}  // namespace

size_t ResolveDefaultStackSize() {
  const char* env_kb = std::getenv("CYBER_CROUTINE_STACK_SIZE_KB");
  if (env_kb != nullptr && env_kb[0] != '\0' && env_kb[0] != '-') {
    char* end = nullptr;
    errno = 0;
    unsigned long kb = std::strtoul(env_kb, &end, 10);
    if (errno == 0 && end != env_kb && *end == '\0' && kb > 0) {
      size_t clamped_kb =
          std::clamp<size_t>(static_cast<size_t>(kb), kMinStackKB, kMaxStackKB);
      return clamped_kb * 1024U;
    }
  }
  return STACK_SIZE;
}

RoutineContext::RoutineContext() : RoutineContext(ResolveDefaultStackSize()) {}

RoutineContext::RoutineContext(size_t requested_stack_size) {
  EnsureAllocated(requested_stack_size);
}

bool RoutineContext::EnsureAllocated(size_t requested_stack_size) {
  if (stack != nullptr && mmap_base != nullptr && stack_size > 0) {
    return true;
  }
  const size_t target_size =
      requested_stack_size > 0 ? requested_stack_size : ResolveDefaultStackSize();
  const size_t page_size = GetPageSize();
  stack_size =
      AlignUp(std::clamp(target_size, kMinStackSize, kMaxStackSize), page_size);
  mmap_size = stack_size + page_size;

  void* mem = mmap(nullptr, mmap_size, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (mem == MAP_FAILED) {
    AERROR << "RoutineContext mmap(" << mmap_size
           << ") failed: " << strerror(errno);
    mmap_base = nullptr;
    mmap_size = 0;
    stack = nullptr;
    stack_size = 0;
    return false;
  }

  mmap_base = mem;
  if (mprotect(mmap_base, page_size, PROT_NONE) == 0) {
    has_guard_page = true;
  } else {
    AWARN << "RoutineContext mprotect guard page failed: " << strerror(errno);
    has_guard_page = false;
  }
  stack = static_cast<char*>(mmap_base) + page_size;
  return true;
}

RoutineContext::~RoutineContext() {
  if (mmap_base != nullptr && mmap_size > 0) {
    munmap(mmap_base, mmap_size);
    mmap_base = nullptr;
    mmap_size = 0;
    stack = nullptr;
    sp = nullptr;
    stack_size = 0;
  }
}

bool MakeContext(const func& f1, const void* arg, RoutineContext* ctx) {
  if (ctx == nullptr || !ctx->EnsureAllocated()) {
    AERROR << "Invalid RoutineContext in MakeContext.";
    return false;
  }
#ifdef CYBER_CROUTINE_ASAN
  // A cancelled coroutine may leave stack-frame poison behind without
  // unwinding; clear it on the usable stack only, never the guard page.
  __asan_unpoison_memory_region(ctx->stack, ctx->stack_size);
#endif
  if (ctx->stack_size < 2 * sizeof(void*) + REGISTERS_SIZE) {
    AERROR << "RoutineContext stack_size too small: " << ctx->stack_size;
    return false;
  }
  ctx->sp = ctx->stack + ctx->stack_size - 2 * sizeof(void*) - REGISTERS_SIZE;
  std::memset(ctx->sp, 0, REGISTERS_SIZE);
#ifdef __aarch64__
  char* sp = ctx->stack + ctx->stack_size - sizeof(void*);
#else
  char* sp = ctx->stack + ctx->stack_size - 2 * sizeof(void*);
#endif
  *reinterpret_cast<void**>(sp) = reinterpret_cast<void*>(f1);
  sp -= sizeof(void*);
  *reinterpret_cast<void**>(sp) = const_cast<void*>(arg);
  return true;
}

}  // namespace croutine
}  // namespace cyber
}  // namespace apollo
