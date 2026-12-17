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

#ifndef CYBER_DATA_DATA_NOTIFIER_H_
#define CYBER_DATA_DATA_NOTIFIER_H_

#include <atomic>
#include <functional>
#include <memory>
#include <mutex>
#include <utility>
#include <vector>

#include "cyber/common/log.h"
#include "cyber/common/macros.h"
#include "cyber/data/cache_buffer.h"
#include "cyber/event/perf_event_cache.h"
#include "cyber/time/time.h"

namespace apollo {
namespace cyber {
namespace data {

using apollo::cyber::Time;
using apollo::cyber::base::AtomicHashMap;
using apollo::cyber::event::PerfEventCache;

#if defined(__cpp_lib_atomic_shared_ptr) && __cpp_lib_atomic_shared_ptr >= 201711L
template <typename T>
class AtomicSharedPtr {
 public:
  AtomicSharedPtr() = default;

  std::shared_ptr<const T> Load() const {
    return value_.load(std::memory_order_acquire);
  }

  void Store(std::shared_ptr<const T> value) {
    value_.store(std::move(value), std::memory_order_release);
  }

 private:
  std::atomic<std::shared_ptr<const T>> value_{};
};
#else
template <typename T>
class AtomicSharedPtr {
 public:
  AtomicSharedPtr() = default;

  std::shared_ptr<const T> Load() const {
    return std::atomic_load_explicit(&value_, std::memory_order_acquire);
  }

  void Store(std::shared_ptr<const T> value) {
    std::atomic_store_explicit(&value_, std::move(value),
                               std::memory_order_release);
  }

 private:
  std::shared_ptr<const T> value_;
};
#endif

struct Notifier {
  using Callback = std::function<void()>;
  // Direct users set this before AddNotifier. Visitors can replace their
  // callback concurrently after registration, including from inside a call.
  Callback callback;
  AtomicSharedPtr<Callback> registered_callback;
};

class DataNotifier {
 public:
  using NotifyVector = std::vector<std::weak_ptr<Notifier>>;
  ~DataNotifier() {}

  void AddNotifier(uint64_t channel_id,
                   const std::shared_ptr<Notifier>& notifier);

  bool Notify(const uint64_t channel_id);

 private:
  std::mutex notifies_map_mutex_;
  // Entries are inserted once. Registration publishes an immutable snapshot
  // so Notify can run concurrently and callbacks may register other readers.
  using Slot = AtomicSharedPtr<NotifyVector>;
  AtomicHashMap<uint64_t, Slot> notifies_map_;

  DECLARE_SINGLETON(DataNotifier)
};

inline DataNotifier::DataNotifier() {}

inline void DataNotifier::AddNotifier(
    uint64_t channel_id, const std::shared_ptr<Notifier>& notifier) {
  std::lock_guard<std::mutex> lock(notifies_map_mutex_);
  Slot* slot = nullptr;
  if (!notifies_map_.Get(channel_id, &slot)) {
    notifies_map_.Set(channel_id);
    notifies_map_.Get(channel_id, &slot);
  }
  auto next = std::make_shared<NotifyVector>();
  if (auto current = slot->Load()) {
    next->reserve(current->size() + 1);
    for (const auto& weak : *current) {
      if (!weak.expired()) next->emplace_back(weak);
    }
  }
  next->emplace_back(notifier);
  slot->Store(std::move(next));
}

inline bool DataNotifier::Notify(const uint64_t channel_id) {
  Slot* slot = nullptr;
  if (!notifies_map_.Get(channel_id, &slot)) return false;
  auto current = slot->Load();
  if (!current) return false;
  bool live = false;
  for (const auto& weak : *current) {
    if (auto notifier = weak.lock()) {
      live = true;
      auto registered = notifier->registered_callback.Load();
      const auto& callback = registered ? *registered : notifier->callback;
      if (callback) callback();
    }
  }
  return live;
}

}  // namespace data
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_DATA_DATA_NOTIFIER_H_
