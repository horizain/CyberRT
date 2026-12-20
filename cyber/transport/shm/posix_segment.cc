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
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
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
#include "cyber/transport/shm/shm_permissions.h"

namespace apollo {
namespace cyber {
namespace transport {

namespace {

// Only for a new, exclusively created object. Populate just the control
// pages before mmap: simultaneous first-write faults otherwise contend with
// other channels' mmap/munmap in the same process. Payloads stay sparse.
bool PopulateMetadata(int fd, size_t bytes) {
  static char zeros[16 * 1024] = {};
  constexpr int kMaxBuffers = 32;
  off_t offset = 0;
  while (bytes != 0) {
    iovec buffers[kMaxBuffers];
    int count = 0;
    size_t remaining = bytes;
    while (remaining != 0 && count < kMaxBuffers) {
      const size_t n = std::min(remaining, sizeof(zeros));
      buffers[count++] = {zeros, n};
      remaining -= n;
    }
    const ssize_t written = pwritev(fd, buffers, count, offset);
    if (written < 0 && errno == EINTR) continue;
    if (written <= 0) {
      if (written == 0) errno = EIO;
      return false;
    }
    offset += written;
    bytes -= static_cast<size_t>(written);
  }
  return true;
}

// MAP_POPULATE alone is best-effort. Reserve the tmpfs backing first so an
// exhausted device fails initialization instead of faulting on a later write.
void* MapSegment(int fd, size_t size, size_t limit) {
  int flags = MAP_SHARED;
  if (limit != 0) {
    if (size > limit) {
      errno = EFBIG;
      return MAP_FAILED;
    }
    int rc;
    do {
      rc = fallocate(fd, 0, 0, static_cast<off_t>(size));
    } while (rc < 0 && errno == EINTR);
    if (rc < 0) return MAP_FAILED;
    flags |= MAP_POPULATE;
  }
  return mmap(nullptr, size, PROT_READ | PROT_WRITE, flags, fd, 0);
}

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

std::shared_ptr<PosixSegment> PosixSegment::CreatePrefaulted(
    uint64_t channel_id, size_t payload, size_t max_bytes) {
  if (payload > ShmConf::MaxMessageSize() ||
      ShmConf(payload).managed_shm_size() > max_bytes) {
    return nullptr;
  }
  auto segment = std::make_shared<PosixSegment>(channel_id);
  segment->prefault_limit_ = max_bytes;
  if (!segment->InitOnly(payload)) return nullptr;
  // A subsequent external resize can have a different capacity. Only the
  // initial mapping was budgeted. Later remaps follow the normal sparse path.
  segment->prefault_limit_ = 0;
  return segment;
}

bool PosixSegment::OpenOrCreate() {
  if (init_) {
    return true;
  }

  // create managed_shm_
  int fd = shm_permissions::CreateExclusive(shm_name_.c_str(), 0644, 0);
  if (fd < 0) {
    if (EEXIST == errno || EACCES == errno) {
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

  const size_t metadata =
      sizeof(State) +
      (conf_.block_num() + ShmConf::ARENA_BLOCK_NUM) * sizeof(Block);
  if (!prefault_limit_ && !PopulateMetadata(fd, metadata)) {
    AERROR << "Failed to reserve SHM metadata: " << strerror(errno);
    close(fd);
    shm_unlink(shm_name_.c_str());
    return false;
  }

  // attach managed_shm_
  void* mapped = MapSegment(fd, req_size, prefault_limit_);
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
  mapping->lock_id = mapping_lock_id_;
  mapping->owns_refcount = true;

  managed_shm_ = mapped;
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
  int fd =
      shm_permissions::OpenExistingReadWrite(shm_name_.c_str(), 0, false);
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
  void* mapped = MapSegment(fd, map_sz, prefault_limit_);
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

  // Wait briefly for creator to publish State::magic_ (release store).
  for (int retry = 0; retry < 100 && st->magic() == 0; ++retry) {
    std::this_thread::sleep_for(std::chrono::microseconds(500));
  }
  std::string layout_err;
  if (!st->ValidateLayout(&layout_err)) {
    AERROR << "shm layout incompatible for " << shm_name_ << ": " << layout_err
           << ". Clean stale /dev/shm/cyber_shm_* segments before restarting.";
    return false;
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
  mapping->lock_id = mapping_lock_id_;
  mapping->owns_refcount = true;

  managed_shm_ = mapped;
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
    if (errno == ENOENT) return true;
    AERROR << "shm_unlink failed: " << strerror(errno);
    return false;
  }
  return true;
}

void PosixSegment::Reset() {
  state_ = nullptr;
  blocks_ = nullptr;
  arena_blocks_ = nullptr;
  // SegmentMapping owns the mmap and its exact length, even after a remap.
  mapping_.reset();
  managed_shm_ = nullptr;
}

}  // namespace transport
}  // namespace cyber
}  // namespace apollo
