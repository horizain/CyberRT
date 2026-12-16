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

#include "cyber/transport/shm/xsi_segment.h"

#include <sys/ipc.h>
#include <sys/shm.h>
#include <sys/types.h>
#include <time.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <thread>

#include "cyber/common/log.h"
#include "cyber/common/util.h"
#include "cyber/transport/shm/segment.h"
#include "cyber/transport/shm/shm_conf.h"

namespace apollo {
namespace cyber {
namespace transport {

namespace {

uint64_t NextXsiSegmentGenerationSeed() {
  struct timespec ts {};
  clock_gettime(CLOCK_MONOTONIC, &ts);
  static std::atomic<uint32_t> local_epoch{1};
  const uint32_t epoch =
      (static_cast<uint32_t>(ts.tv_nsec) ^
       local_epoch.fetch_add(1, std::memory_order_relaxed)) |
      1U;
  return static_cast<uint64_t>(epoch) << 32;
}

}  // namespace

XsiSegment::XsiSegment(uint64_t channel_id) : Segment(channel_id) {
  key_ = static_cast<key_t>(channel_id);
}

XsiSegment::~XsiSegment() { Destroy(); }

bool XsiSegment::OpenOrCreate() {
  if (init_) {
    return true;
  }

  // create managed_shm_
  int retry = 0;
  int shmid = 0;
  while (retry < 2) {
    shmid = shmget(key_, conf_.managed_shm_size(), 0644 | IPC_CREAT | IPC_EXCL);
    if (shmid != -1) {
      break;
    }

    if (EINVAL == errno) {
      AINFO << "need larger space, recreate.";
      Reset();
      Remove();
      ++retry;
    } else if (EEXIST == errno) {
      ADEBUG << "shm already exist, open only.";
      return OpenOnly();
    } else {
      break;
    }
  }

  if (shmid == -1) {
    AERROR << "create shm failed, error code: " << strerror(errno);
    return false;
  }

  // attach managed_shm_
  void* mapped = shmat(shmid, nullptr, 0);
  if (mapped == reinterpret_cast<void*>(-1)) {
    AERROR << "attach shm failed, error: " << strerror(errno);
    managed_shm_ = nullptr;
    shmctl(shmid, IPC_RMID, 0);
    return false;
  }

  auto mapping = std::make_shared<SegmentMapping>();
  mapping->base = mapped;
  mapping->size = conf_.managed_shm_size();
  mapping->unmap_fn = [](void* addr, size_t) {
    if (addr != nullptr) {
      shmdt(addr);
    }
  };
  const key_t remove_key = key_;
  mapping->remove_fn = [remove_key]() {
    int id = shmget(remove_key, 0, 0644);
    if (id != -1) {
      shmctl(id, IPC_RMID, 0);
    }
  };

  // create field state_
  State* st = new (mapped) State(conf_.ceiling_msg_size());
  conf_.Update(st->ceiling_msg_size());

  // create field blocks_ and seed generation epoch
  const uint64_t gen_seed = NextXsiSegmentGenerationSeed();
  Block* blks =
      new (static_cast<char*>(mapped) + sizeof(State)) Block[conf_.block_num()];
  for (uint32_t k = 0; k < conf_.block_num(); ++k) {
    blks[k].InitGeneration(gen_seed);
  }

  // create field arena_blocks_
  Block* ablks = new (static_cast<char*>(mapped) + sizeof(State) +
                      conf_.block_num() * sizeof(Block))
      Block[ShmConf::ARENA_BLOCK_NUM];
  for (uint32_t k = 0; k < ShmConf::ARENA_BLOCK_NUM; ++k) {
    ablks[k].InitGeneration(gen_seed);
  }

  // create block buf
  mapping->block_buf_addrs.resize(conf_.block_num());
  for (uint32_t i = 0; i < conf_.block_num(); ++i) {
    uint8_t* addr =
        new (static_cast<char*>(mapped) + sizeof(State) +
             conf_.block_num() * sizeof(Block) +
             ShmConf::ARENA_BLOCK_NUM * sizeof(Block) +
             i * conf_.block_buf_size()) uint8_t[conf_.block_buf_size()];
    mapping->block_buf_addrs[i] = addr;
  }

  // create arena block buf (ARENA_BLOCK_BUF_SIZE includes MESSAGE_INFO_SIZE)
  mapping->arena_block_buf_addrs.resize(ShmConf::ARENA_BLOCK_NUM);
  for (uint32_t ai = 0; ai < ShmConf::ARENA_BLOCK_NUM; ++ai) {
    uint8_t* addr =
        new (static_cast<char*>(mapped) + sizeof(State) +
             conf_.block_num() * sizeof(Block) +
             ShmConf::ARENA_BLOCK_NUM * sizeof(Block) +
             conf_.block_num() * conf_.block_buf_size() +
             ai * ShmConf::ARENA_BLOCK_BUF_SIZE)
            uint8_t[ShmConf::ARENA_BLOCK_BUF_SIZE];
    mapping->arena_block_buf_addrs[ai] = addr;
  }

  mapping->mapping_epoch =
      mapping_epoch_counter_.fetch_add(1, std::memory_order_relaxed) + 1;
  mapping->block_num = conf_.block_num();
  mapping->ceiling_msg_size = conf_.ceiling_msg_size();
  mapping->block_buf_size = conf_.block_buf_size();
  mapping->arena_block_buf_size = ShmConf::ARENA_BLOCK_BUF_SIZE;
  mapping->state = st;
  mapping->blocks = blks;
  mapping->arena_blocks = ablks;

  st->IncreaseReferenceCounts();
  mapping->owns_refcount = true;

  {
    std::lock_guard<std::mutex> _g(block_buf_lock_);
    block_buf_addrs_.clear();
    for (uint32_t k = 0; k < conf_.block_num(); ++k) {
      block_buf_addrs_[k] = mapping->block_buf_addrs[k];
    }
  }
  {
    std::lock_guard<std::mutex> _g(arena_block_buf_lock_);
    arena_block_buf_addrs_.clear();
    for (uint32_t k = 0; k < ShmConf::ARENA_BLOCK_NUM; ++k) {
      arena_block_buf_addrs_[k] = mapping->arena_block_buf_addrs[k];
    }
  }

  managed_shm_ = mapped;
  state_ = st;
  blocks_ = blks;
  arena_blocks_ = ablks;
  mapping_ = std::move(mapping);
  init_ = true;
  ADEBUG << "open or create true.";
  return true;
}

bool XsiSegment::OpenOnly() {
  if (init_) {
    return true;
  }

  // get managed_shm_
  int shmid = shmget(key_, 0, 0644);
  if (shmid == -1) {
    AERROR << "get shm failed. error: " << strerror(errno);
    return false;
  }

  struct shmid_ds ds {};
  if (shmctl(shmid, IPC_STAT, &ds) == -1 || ds.shm_segsz < sizeof(State)) {
    AERROR << "xsi shm IPC_STAT failed or segment too small: " << ds.shm_segsz;
    return false;
  }

  // attach managed_shm_
  void* mapped = shmat(shmid, nullptr, 0);
  if (mapped == reinterpret_cast<void*>(-1)) {
    AERROR << "attach shm failed, error: " << strerror(errno);
    managed_shm_ = nullptr;
    return false;
  }

  auto mapping = std::make_shared<SegmentMapping>();
  mapping->base = mapped;
  mapping->size = ds.shm_segsz;
  mapping->unmap_fn = [](void* addr, size_t) {
    if (addr != nullptr) {
      shmdt(addr);
    }
  };
  const key_t remove_key = key_;
  mapping->remove_fn = [remove_key]() {
    int id = shmget(remove_key, 0, 0644);
    if (id != -1) {
      shmctl(id, IPC_RMID, 0);
    }
  };

  State* st = reinterpret_cast<State*>(mapped);

  // Wait briefly for creator to initialize State::ceiling_msg_size_.
  for (int retry = 0; retry < 100 && st->ceiling_msg_size() == 0; ++retry) {
    std::this_thread::sleep_for(std::chrono::microseconds(500));
  }
  const uint64_t ceiling = st->ceiling_msg_size();
  if (ceiling == 0 || ceiling > ShmConf::MaxMessageSize()) {
    AERROR << "xsi shm state invalid ceiling_msg_size=" << ceiling;
    return false;
  }
  conf_.Update(ceiling);
  if (ds.shm_segsz < conf_.managed_shm_size()) {
    AERROR << "xsi shm size (" << ds.shm_segsz << ") < required ("
           << conf_.managed_shm_size() << ").";
    return false;
  }

  Block* blks =
      reinterpret_cast<Block*>(static_cast<char*>(mapped) + sizeof(State));
  Block* ablks = reinterpret_cast<Block*>(static_cast<char*>(mapped) +
                                          sizeof(State) +
                                          sizeof(Block) * conf_.block_num());

  mapping->block_buf_addrs.resize(conf_.block_num());
  for (uint32_t i = 0; i < conf_.block_num(); ++i) {
    mapping->block_buf_addrs[i] = reinterpret_cast<uint8_t*>(
        static_cast<char*>(mapped) + sizeof(State) +
        conf_.block_num() * sizeof(Block) +
        ShmConf::ARENA_BLOCK_NUM * sizeof(Block) +
        i * conf_.block_buf_size());
  }

  mapping->arena_block_buf_addrs.resize(ShmConf::ARENA_BLOCK_NUM);
  for (uint32_t ai = 0; ai < ShmConf::ARENA_BLOCK_NUM; ++ai) {
    mapping->arena_block_buf_addrs[ai] = reinterpret_cast<uint8_t*>(
        static_cast<char*>(mapped) + sizeof(State) +
        conf_.block_num() * sizeof(Block) +
        ShmConf::ARENA_BLOCK_NUM * sizeof(Block) +
        conf_.block_num() * conf_.block_buf_size() +
        ai * ShmConf::ARENA_BLOCK_BUF_SIZE);
  }

  mapping->mapping_epoch =
      mapping_epoch_counter_.fetch_add(1, std::memory_order_relaxed) + 1;
  mapping->block_num = conf_.block_num();
  mapping->ceiling_msg_size = conf_.ceiling_msg_size();
  mapping->block_buf_size = conf_.block_buf_size();
  mapping->arena_block_buf_size = ShmConf::ARENA_BLOCK_BUF_SIZE;
  mapping->state = st;
  mapping->blocks = blks;
  mapping->arena_blocks = ablks;

  st->IncreaseReferenceCounts();
  mapping->owns_refcount = true;

  {
    std::lock_guard<std::mutex> _g(block_buf_lock_);
    block_buf_addrs_.clear();
    for (uint32_t k = 0; k < conf_.block_num(); ++k) {
      block_buf_addrs_[k] = mapping->block_buf_addrs[k];
    }
  }
  {
    std::lock_guard<std::mutex> _g(arena_block_buf_lock_);
    arena_block_buf_addrs_.clear();
    for (uint32_t k = 0; k < ShmConf::ARENA_BLOCK_NUM; ++k) {
      arena_block_buf_addrs_[k] = mapping->arena_block_buf_addrs[k];
    }
  }

  managed_shm_ = mapped;
  state_ = st;
  blocks_ = blks;
  arena_blocks_ = ablks;
  mapping_ = std::move(mapping);
  init_ = true;
  ADEBUG << "open only true.";
  return true;
}

bool XsiSegment::Remove() {
  int shmid = shmget(key_, 0, 0644);
  if (shmid == -1 || shmctl(shmid, IPC_RMID, 0) == -1) {
    AERROR << "remove shm failed, error code: " << strerror(errno);
    return false;
  }
  ADEBUG << "remove success.";
  return true;
}

void XsiSegment::Reset() {
  state_ = nullptr;
  blocks_ = nullptr;
  arena_blocks_ = nullptr;
  {
    std::lock_guard<std::mutex> _g(block_buf_lock_);
    block_buf_addrs_.clear();
  }
  {
    std::lock_guard<std::mutex> _g(arena_block_buf_lock_);
    arena_block_buf_addrs_.clear();
  }
  if (mapping_) {
    mapping_.reset();
    managed_shm_ = nullptr;
    return;
  }
  if (managed_shm_ != nullptr) {
    shmdt(managed_shm_);
    managed_shm_ = nullptr;
    return;
  }
}

}  // namespace transport
}  // namespace cyber
}  // namespace apollo
