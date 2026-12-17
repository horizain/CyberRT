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

#include "cyber/data/data_dispatcher.h"

#include <atomic>
#include <future>
#include <memory>
#include <thread>
#include <vector>

#include "gtest/gtest.h"

#include "cyber/common/util.h"
#include "cyber/data/data_visitor_base.h"

namespace apollo {
namespace cyber {
namespace data {

template <typename T>
using BufferVector =
    std::vector<std::weak_ptr<CacheBuffer<std::shared_ptr<T>>>>;

auto channel0 = common::Hash("/channel0");
auto channel1 = common::Hash("/channel1");

TEST(DataDispatcher, AddBuffer) {
  auto cache_buffer1 = new CacheBuffer<std::shared_ptr<int>>(2);
  auto buffer0 = ChannelBuffer<int>(channel0, cache_buffer1);
  auto cache_buffer2 = new CacheBuffer<std::shared_ptr<int>>(2);
  auto buffer1 = ChannelBuffer<int>(channel1, cache_buffer2);
  auto dispatcher = DataDispatcher<int>::Instance();
  dispatcher->AddBuffer(buffer0);
  dispatcher->AddBuffer(buffer1);
}

TEST(DataDispatcher, Dispatch) {
  auto cache_buffer = new CacheBuffer<std::shared_ptr<int>>(10);
  auto buffer = ChannelBuffer<int>(channel0, cache_buffer);
  auto dispatcher = DataDispatcher<int>::Instance();
  auto msg = std::make_shared<int>(1);

  EXPECT_FALSE(dispatcher->Dispatch(channel0, msg));
  dispatcher->AddBuffer(buffer);
  EXPECT_FALSE(dispatcher->Dispatch(channel0, msg));
  auto notifier = std::make_shared<Notifier>();
  DataNotifier::Instance()->AddNotifier(channel0, notifier);
  EXPECT_TRUE(dispatcher->Dispatch(channel0, msg));
}

TEST(DataNotifier, ConcurrentReregistrationAndNotifications) {
  constexpr int kRegisterIterations = 10000;
  constexpr int kNotifyIterations = 10000;
  class Visitor : public DataVisitorBase {
   public:
    explicit Visitor(uint64_t channel_id) {
      data_notifier_->AddNotifier(channel_id, notifier_);
    }
  };
  const auto channel = common::Hash("/channel_notify_concurrent");
  Visitor visitor(channel);
  std::atomic<int> callback_hits{0};
  std::promise<void> registered;
  auto ready = registered.get_future();
  std::thread registrar([&] {
    for (int i = 0; i < kRegisterIterations; ++i) {
      visitor.RegisterNotifyCallback([&callback_hits] {
        callback_hits.fetch_add(1, std::memory_order_relaxed);
      });
      if (i == 0) registered.set_value();
    }
  });
  ready.wait();
  std::atomic<int> successful_notifies{0};
  std::thread notifier([&] {
    for (int i = 0; i < kNotifyIterations; ++i) {
      if (DataNotifier::Instance()->Notify(channel)) {
        successful_notifies.fetch_add(1, std::memory_order_relaxed);
      }
    }
  });
  int main_notifies = 0;
  for (int i = 0; i < kNotifyIterations; ++i) {
    if (DataNotifier::Instance()->Notify(channel)) {
      ++main_notifies;
    }
  }
  registrar.join();
  notifier.join();
  EXPECT_EQ(main_notifies, kNotifyIterations);
  EXPECT_EQ(successful_notifies.load(), kNotifyIterations);
  const int hits_before_final = callback_hits.load(std::memory_order_relaxed);
  EXPECT_EQ(hits_before_final, 2 * kNotifyIterations);
  std::atomic<int> final_calls{0};
  visitor.RegisterNotifyCallback(
      [&final_calls] { final_calls.fetch_add(1, std::memory_order_relaxed); });
  EXPECT_TRUE(DataNotifier::Instance()->Notify(channel));
  EXPECT_EQ(final_calls.load(std::memory_order_relaxed), 1);
  EXPECT_EQ(callback_hits.load(std::memory_order_relaxed), hits_before_final);
}

}  // namespace data
}  // namespace cyber
}  // namespace apollo
