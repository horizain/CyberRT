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

#include "cyber/transport/shm/posix_segment.h"

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <thread>

#include "cyber/common/log.h"
#include "cyber/common/util.h"
#include "cyber/transport/shm/block.h"
#include "cyber/transport/shm/segment.h"
#include "cyber/transport/shm/shm_conf.h"

namespace apollo {
namespace cyber {
namespace transport {

namespace {

uint64_t NextSegmentGenerationSeed() {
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

PosixSegment::PosixSegment(uint64_t channel_id) : Segment(channel_id) {
  shm_name_ = "/cyber_shm_" + std::to_string(channel_id);
}

PosixSegment::~PosixSegment() { Destroy(); }

bool PosixSegment::OpenOrCreate() {
  if (init_) {
    return true;
  }

  // create managed_shm_
  int fd = shm_open(shm_name_.c_str(), O_RDWR | O_CREAT | O_EXCL, 0644);
  if (fd < 0) {
    if (EEXIST == errno) {
      ADEBUG << "shm already exist, open only.";
      return OpenOnly();
    } else {
      AERROR << "create shm failed, error: " << strerror(errno);
      return false;
    }
  }

  const size_t req_size = conf_.managed_shm_size();
  if (ftruncate(fd, static_cast<off_t>(req_size)) < 0) {
    AERROR << "ftruncate failed: " << strerror(errno);
    close(fd);
    shm_unlink(shm_name_.c_str());
    return false;
  }

  // attach managed_shm_
  void* mapped =
      mmap(nullptr, req_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  close(fd);
  if (mapped == MAP_FAILED) {
    AERROR << "attach shm failed:" << strerror(errno);
    shm_unlink(shm_name_.c_str());
    return false;
  }

  // Immediately own the mmap via SegmentMapping for exception-safe cleanup.
  auto mapping = std::make_shared<SegmentMapping>();
  mapping->base = mapped;
  mapping->size = req_size;
  mapping->unmap_fn = [](void* addr, size_t sz) {
    if (addr != nullptr && sz > 0) {
      munmap(addr, sz);
    }
  };
  const std::string unlink_name = shm_name_;
  mapping->remove_fn = [unlink_name]() { shm_unlink(unlink_name.c_str()); };

  // create field state_
  State* st = new (mapped) State(conf_.ceiling_msg_size());
  conf_.Update(st->ceiling_msg_size());

  // create field blocks_ and seed per-segment generation epoch to prevent
  // cross-epoch ABA collisions after Recreate().
  const uint64_t gen_seed = NextSegmentGenerationSeed();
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
    std::lock_guard<std::mutex> lg(block_buf_lock_);
    block_buf_addrs_.clear();
    for (uint32_t k = 0; k < conf_.block_num(); ++k) {
      block_buf_addrs_[k] = mapping->block_buf_addrs[k];
    }
  }
  {
    std::lock_guard<std::mutex> lg(arena_block_buf_lock_);
    arena_block_buf_addrs_.clear();
    for (uint32_t k = 0; k < ShmConf::ARENA_BLOCK_NUM; ++k) {
      arena_block_buf_addrs_[k] = mapping->arena_block_buf_addrs[k];
    }
  }

  managed_shm_ = mapped;
  mapped_size_ = req_size;
  state_ = st;
  blocks_ = blks;
  arena_blocks_ = ablks;
  mapping_ = std::move(mapping);
  init_ = true;
  return true;
}

bool PosixSegment::OpenOnly() {
  if (init_) {
    return true;
  }

  // get managed_shm_
  int fd = shm_open(shm_name_.c_str(), O_RDWR, 0644);
  if (fd == -1) {
    AERROR << "get shm failed: " << strerror(errno);
    return false;
  }

  struct stat file_attr {};
  for (int retry = 0; retry < 100; ++retry) {
    if (fstat(fd, &file_attr) == 0 &&
        file_attr.st_size >= static_cast<off_t>(sizeof(State))) {
      break;
    }
    std::this_thread::sleep_for(std::chrono::microseconds(500));
  }

  if (file_attr.st_size < static_cast<off_t>(sizeof(State))) {
    AERROR << "fstat failed or shm not initialized, size=" << file_attr.st_size;
    close(fd);
    return false;
  }

  const size_t map_sz = static_cast<size_t>(file_attr.st_size);
  void* mapped =
      mmap(nullptr, map_sz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  close(fd);
  if (mapped == MAP_FAILED) {
    AERROR << "attach shm failed: " << strerror(errno);
    return false;
  }

  auto mapping = std::make_shared<SegmentMapping>();
  mapping->base = mapped;
  mapping->size = map_sz;
  mapping->unmap_fn = [](void* addr, size_t sz) {
    if (addr != nullptr && sz > 0) {
      munmap(addr, sz);
    }
  };
  const std::string unlink_name = shm_name_;
  mapping->remove_fn = [unlink_name]() { shm_unlink(unlink_name.c_str()); };

  State* st = reinterpret_cast<State*>(mapped);

  // Wait briefly for creator to initialize State::ceiling_msg_size_.
  for (int retry = 0; retry < 100 && st->ceiling_msg_size() == 0; ++retry) {
    std::this_thread::sleep_for(std::chrono::microseconds(500));
  }
  const uint64_t ceiling = st->ceiling_msg_size();
  if (ceiling == 0 || ceiling > ShmConf::MaxMessageSize()) {
    AERROR << "shm state invalid ceiling_msg_size=" << ceiling << " for "
           << shm_name_;
    return false;
  }
  conf_.Update(ceiling);
  if (map_sz < conf_.managed_shm_size()) {
    AERROR << "shm mapped_size (" << map_sz << ") < required ("
           << conf_.managed_shm_size() << ") for " << shm_name_;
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
    std::lock_guard<std::mutex> lg(block_buf_lock_);
    block_buf_addrs_.clear();
    for (uint32_t k = 0; k < conf_.block_num(); ++k) {
      block_buf_addrs_[k] = mapping->block_buf_addrs[k];
    }
  }
  {
    std::lock_guard<std::mutex> lg(arena_block_buf_lock_);
    arena_block_buf_addrs_.clear();
    for (uint32_t k = 0; k < ShmConf::ARENA_BLOCK_NUM; ++k) {
      arena_block_buf_addrs_[k] = mapping->arena_block_buf_addrs[k];
    }
  }

  managed_shm_ = mapped;
  mapped_size_ = map_sz;
  state_ = st;
  blocks_ = blks;
  arena_blocks_ = ablks;
  mapping_ = std::move(mapping);
  init_ = true;
  ADEBUG << "open only true.";
  return true;
}

bool PosixSegment::Remove() {
  if (shm_unlink(shm_name_.c_str()) < 0) {
    AERROR << "shm_unlink failed: " << strerror(errno);
    return false;
  }
  return true;
}

void PosixSegment::Reset() {
  state_ = nullptr;
  blocks_ = nullptr;
  arena_blocks_ = nullptr;
  {
    std::lock_guard<std::mutex> lg(block_buf_lock_);
    block_buf_addrs_.clear();
  }
  {
    std::lock_guard<std::mutex> lg(arena_block_buf_lock_);
    arena_block_buf_addrs_.clear();
  }
  if (mapping_) {
    mapping_.reset();
    mapped_size_ = 0;
    managed_shm_ = nullptr;
    return;
  }
  if (managed_shm_ != nullptr) {
    munmap(managed_shm_,
           mapped_size_ > 0 ? mapped_size_ : conf_.managed_shm_size());
    mapped_size_ = 0;
    managed_shm_ = nullptr;
    return;
  }
}

}  // namespace transport
}  // namespace cyber
}  // namespace apollo
