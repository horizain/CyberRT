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

#include "cyber/transport/shm/state.h"

#include <cstring>
#include <sstream>

#include "cyber/transport/shm/block.h"
#include "cyber/transport/shm/shm_conf.h"

namespace apollo {
namespace cyber {
namespace transport {

static_assert(sizeof(State) <= 1024,
              "State exceeds ShmConf::STATE_SIZE (1024 bytes)");
static_assert(sizeof(std::atomic<uint64_t>) == sizeof(uint64_t),
              "atomic<uint64_t> size must match uint64_t for raw header read");
static_assert(sizeof(std::atomic<uint32_t>) == sizeof(uint32_t),
              "atomic<uint32_t> size must match uint32_t for raw header read");

namespace {

bool CheckHeaderFields(uint64_t magic, uint32_t layout_version,
                       uint32_t state_size, uint32_t block_size,
                       uint32_t arena_block_num, std::string* reason) {
  if (magic != State::kShmStateMagic) {
    if (reason != nullptr) {
      std::ostringstream oss;
      oss << "magic mismatch (got 0x" << std::hex << magic << ", expected 0x"
          << State::kShmStateMagic << ")";
      *reason = oss.str();
    }
    return false;
  }
  if (layout_version != State::kShmLayoutVersion) {
    if (reason != nullptr) {
      *reason = "layout_version mismatch (got " +
                std::to_string(layout_version) + ", expected " +
                std::to_string(State::kShmLayoutVersion) + ")";
    }
    return false;
  }
  if (state_size != static_cast<uint32_t>(sizeof(State))) {
    if (reason != nullptr) {
      *reason = "sizeof(State) mismatch (got " + std::to_string(state_size) +
                ", expected " + std::to_string(sizeof(State)) + ")";
    }
    return false;
  }
  if (block_size != static_cast<uint32_t>(sizeof(Block))) {
    if (reason != nullptr) {
      *reason = "sizeof(Block) mismatch (got " + std::to_string(block_size) +
                ", expected " + std::to_string(sizeof(Block)) + ")";
    }
    return false;
  }
  if (arena_block_num != ShmConf::ARENA_BLOCK_NUM) {
    if (reason != nullptr) {
      *reason = "ARENA_BLOCK_NUM mismatch (got " +
                std::to_string(arena_block_num) + ", expected " +
                std::to_string(ShmConf::ARENA_BLOCK_NUM) + ")";
    }
    return false;
  }
  return true;
}

}  // namespace

State::State(const uint64_t& ceiling_msg_size) {
  layout_version_.store(kShmLayoutVersion, std::memory_order_relaxed);
  state_size_.store(static_cast<uint32_t>(sizeof(State)),
                    std::memory_order_relaxed);
  block_size_.store(static_cast<uint32_t>(sizeof(Block)),
                    std::memory_order_relaxed);
  arena_block_num_.store(ShmConf::ARENA_BLOCK_NUM, std::memory_order_relaxed);
  ceiling_msg_size_.store(ceiling_msg_size, std::memory_order_relaxed);
  // Publish magic last with release semantics so OpenOnly() observes a fully
  // initialized State header and ceiling_msg_size_.
  magic_.store(kShmStateMagic, std::memory_order_release);
}

State::~State() {}

bool State::ValidateLayout(std::string* reason) const {
  const uint64_t m = magic_.load(std::memory_order_acquire);
  return CheckHeaderFields(
      m, layout_version_.load(std::memory_order_relaxed),
      state_size_.load(std::memory_order_relaxed),
      block_size_.load(std::memory_order_relaxed),
      arena_block_num_.load(std::memory_order_relaxed), reason);
}

bool State::ValidateRawHeader(const void* data, size_t size,
                              std::string* reason) {
  if (data == nullptr || size < sizeof(State)) {
    if (reason != nullptr) {
      *reason = "segment smaller than sizeof(State)";
    }
    return false;
  }
  const auto* bytes = static_cast<const char*>(data);
  uint64_t magic = 0;
  uint32_t layout_version = 0;
  uint32_t state_size = 0;
  uint32_t block_size = 0;
  uint32_t arena_block_num = 0;
  std::memcpy(&magic, bytes + offsetof(State, magic_), sizeof(magic));
  std::memcpy(&layout_version, bytes + offsetof(State, layout_version_),
              sizeof(layout_version));
  std::memcpy(&state_size, bytes + offsetof(State, state_size_),
              sizeof(state_size));
  std::memcpy(&block_size, bytes + offsetof(State, block_size_),
              sizeof(block_size));
  std::memcpy(&arena_block_num, bytes + offsetof(State, arena_block_num_),
              sizeof(arena_block_num));
  return CheckHeaderFields(magic, layout_version, state_size, block_size,
                           arena_block_num, reason);
}

}  // namespace transport
}  // namespace cyber
}  // namespace apollo
