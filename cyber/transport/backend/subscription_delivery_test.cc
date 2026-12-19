/******************************************************************************
 * Copyright 2026 The CyberRT V11 Authors. All Rights Reserved.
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

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <future>
#include <iostream>
#include <limits>
#include <memory>
#include <mutex>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#ifdef __linux__
#include <dirent.h>
#endif

#include "cyber/message/raw_message.h"
#include "cyber/transport/backend/subscription_delivery.h"
#include "cyber/transport/backend/transport_backend.h"

namespace apollo {
namespace cyber {
namespace transport {
namespace {

using namespace std::chrono_literals;

uint64_t WallNowNs() {
  const int64_t ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                         std::chrono::system_clock::now().time_since_epoch())
                         .count();
  return ns > 0 ? static_cast<uint64_t>(ns) : 0;
}

std::string PayloadToString(const void* data, size_t size) {
  if (data == nullptr || size == 0) {
    return {};
  }
  return std::string(static_cast<const char*>(data), size);
}

class Gate {
 public:
  void Wait() {
    std::unique_lock<std::mutex> lk(mu_);
    entered_ = true;
    cv_.notify_all();
    cv_.wait(lk, [this] { return released_; });
  }

  void Release() {
    std::lock_guard<std::mutex> lk(mu_);
    released_ = true;
    cv_.notify_all();
  }

 private:
  std::mutex mu_;
  std::condition_variable cv_;
  bool entered_ = false;
  bool released_ = false;
};

struct GateRelease {
  Gate& gate;
  ~GateRelease() { gate.Release(); }
};

struct StopJoinGuard {
  std::atomic<bool>& stop;
  std::jthread& thread;
  ~StopJoinGuard() {
    stop.store(true, std::memory_order_release);
    if (thread.joinable()) {
      thread.join();
    }
  }
};

struct SelfStopState {
  std::mutex mu;
  std::condition_variable cv;
  std::weak_ptr<SubscriptionDelivery> weak_delivery;
  bool callback_started = false;
  bool self_locked = false;
  bool self_stopped = false;
  bool publisher_released = false;
  bool release_gate = false;
  bool callback_done = false;
};

struct ScopedSubscription {
  HybridTransportRouter* router = nullptr;
  HybridTransportRouter::SubscriptionId id = 0;

  ~ScopedSubscription() {
    if (router != nullptr && id != 0) {
      router->UnsubscribeScoped(id);
    }
  }
};

bool WaitAtomicEq(const std::atomic<uint64_t>& value, uint64_t expected,
                  std::chrono::milliseconds timeout = 2s) {
  const auto deadline = std::chrono::steady_clock::now() + timeout;
  while (value.load(std::memory_order_relaxed) != expected &&
         std::chrono::steady_clock::now() < deadline) {
    std::this_thread::yield();
  }
  return value.load(std::memory_order_relaxed) == expected;
}

int CountProcessThreads() {
#ifdef __linux__
  DIR* dir = opendir("/proc/self/task");
  if (dir == nullptr) {
    return -1;
  }
  int count = 0;
  while (struct dirent* ent = readdir(dir)) {
    if (std::strcmp(ent->d_name, ".") != 0 &&
        std::strcmp(ent->d_name, "..") != 0) {
      ++count;
    }
  }
  closedir(dir);
  return count;
#else
  return -1;
#endif
}

void ExpectStatsZero(const DeliveryStats& stats) {
  EXPECT_EQ(stats.received.load(), 0u);
  EXPECT_EQ(stats.delivered.load(), 0u);
  EXPECT_EQ(stats.overflow.load(), 0u);
  EXPECT_EQ(stats.expired.load(), 0u);
  EXPECT_EQ(stats.invalid_time.load(), 0u);
  EXPECT_EQ(stats.oversize.load(), 0u);
  EXPECT_EQ(stats.cancelled.load(), 0u);
  EXPECT_EQ(stats.exceptions.load(), 0u);
  EXPECT_EQ(stats.pending.load(), 0u);
  EXPECT_EQ(stats.peak_pending.load(), 0u);
  EXPECT_EQ(stats.max_queue_ns.load(), 0u);
  EXPECT_EQ(stats.max_callback_ns.load(), 0u);
}

TEST(SubscriptionDeliveryTest, OptionsValidationAndStatsDefaults) {
  DeliveryOptions def;
  EXPECT_FALSE(def.Enabled());
  EXPECT_TRUE(def.Valid());
  EXPECT_EQ(def.mode, DeliveryMode::kInline);
  EXPECT_EQ(def.capacity, 8u);
  EXPECT_EQ(def.max_bytes, 16u * 1024u * 1024u);
  EXPECT_EQ(def.lifespan_ms, 0u);
  EXPECT_EQ(def.max_queue_age_ms, 0u);
  EXPECT_EQ(def.future_tolerance_ms, 0u);
  EXPECT_EQ(def.source_clock_offset_ns, 0);
  EXPECT_EQ(def.stats, nullptr);

  DeliveryStats fresh_stats;
  ExpectStatsZero(fresh_stats);

  DeliveryOptions o;
  o.mode = DeliveryMode::kIsolated;
  EXPECT_TRUE(o.Enabled());
  EXPECT_TRUE(o.Valid());
  o.mode = DeliveryMode::kLatest;
  EXPECT_TRUE(o.Enabled());
  EXPECT_TRUE(o.Valid());
  o.mode = static_cast<DeliveryMode>(99);
  EXPECT_TRUE(o.Enabled());
  EXPECT_FALSE(o.Valid());

  o = DeliveryOptions{};
  o.capacity = 0;
  EXPECT_FALSE(o.Valid());
  o.capacity = 4097;
  EXPECT_FALSE(o.Valid());
  o.capacity = 1;
  EXPECT_TRUE(o.Valid());
  EXPECT_TRUE(o.Enabled());
  o.capacity = 4096;
  EXPECT_TRUE(o.Valid());

  o = DeliveryOptions{};
  o.max_bytes = 0;
  EXPECT_FALSE(o.Valid());
  o.max_bytes = 256u * 1024u * 1024u + 1u;
  EXPECT_FALSE(o.Valid());
  o.max_bytes = 1;
  EXPECT_TRUE(o.Valid());
  EXPECT_TRUE(o.Enabled());
  o.max_bytes = 256u * 1024u * 1024u;
  EXPECT_TRUE(o.Valid());

  o = DeliveryOptions{};
  o.max_queue_age_ms = 5;
  EXPECT_TRUE(o.Enabled());
  EXPECT_FALSE(o.Valid());
  o.mode = DeliveryMode::kIsolated;
  EXPECT_TRUE(o.Valid());
  o.mode = DeliveryMode::kLatest;
  EXPECT_TRUE(o.Valid());

  o = DeliveryOptions{};
  o.future_tolerance_ms = 5;
  EXPECT_TRUE(o.Enabled());
  EXPECT_FALSE(o.Valid());
  o.lifespan_ms = 10;
  EXPECT_TRUE(o.Valid());

  o = DeliveryOptions{};
  o.source_clock_offset_ns = -5;
  EXPECT_TRUE(o.Enabled());
  EXPECT_FALSE(o.Valid());
  o.lifespan_ms = 10;
  EXPECT_TRUE(o.Valid());

  o = DeliveryOptions{};
  o.lifespan_ms = 10;
  EXPECT_TRUE(o.Enabled());
  EXPECT_TRUE(o.Valid());

  o = DeliveryOptions{};
  o.stats = std::make_shared<DeliveryStats>();
  EXPECT_TRUE(o.Enabled());
  EXPECT_TRUE(o.Valid());

  auto noop = [](const void*, size_t, const MessageInfo&) {};
  DeliveryOptions invalid;
  invalid.capacity = 0;
  EXPECT_EQ(SubscriptionDelivery::Create(invalid, noop), nullptr);
  EXPECT_NE(SubscriptionDelivery::Create(DeliveryOptions{}, noop), nullptr);
}

TEST(SubscriptionDeliveryTest, InlineDefaultIsSynchronous) {
  std::vector<std::string> received;
  std::vector<uint64_t> seqs;
  auto delivery = SubscriptionDelivery::Create(
      DeliveryOptions{},
      [&](const void* data, size_t size, const MessageInfo& info) {
        received.push_back(PayloadToString(data, size));
        seqs.push_back(info.seq_num());
      });
  ASSERT_NE(delivery, nullptr);

  const std::string a = "alpha";
  MessageInfo ia;
  ia.set_seq_num(7);
  ia.set_send_time(12345);
  delivery->Submit(a.data(), a.size(), ia);
  EXPECT_EQ(received.size(), 1u);
  EXPECT_EQ(received[0], "alpha");
  EXPECT_EQ(seqs[0], 7u);

  const std::string b = "beta";
  MessageInfo ib;
  ib.set_seq_num(8);
  delivery->Submit(b.data(), b.size(), ib);
  EXPECT_EQ(received.size(), 2u);
  EXPECT_EQ(received[1], "beta");
  EXPECT_EQ(seqs[1], 8u);

  MessageInfo iz;
  iz.set_seq_num(9);
  delivery->Submit(nullptr, 0, iz);
  EXPECT_EQ(received.size(), 3u);
  EXPECT_TRUE(received[2].empty());
  EXPECT_EQ(seqs[2], 9u);

  delivery->Stop();
}

TEST(SubscriptionDeliveryTest, IsolatedFifoBoundedEvictionAndOwnership) {
  DeliveryOptions opts;
  opts.mode = DeliveryMode::kIsolated;
  opts.capacity = 2;
  opts.stats = std::make_shared<DeliveryStats>();
  Gate gate;
  std::mutex mu;
  std::condition_variable cv;
  std::vector<std::string> received;
  std::vector<uint64_t> seqs;
  auto delivery = SubscriptionDelivery::Create(
      opts, [&](const void* data, size_t size, const MessageInfo& info) {
        {
          std::lock_guard<std::mutex> lk(mu);
          received.push_back(PayloadToString(data, size));
          seqs.push_back(info.seq_num());
          cv.notify_all();
        }
        gate.Wait();
      });
  ASSERT_NE(delivery, nullptr);
  GateRelease release{gate};

  std::vector<char> first = {'f', 'i', 'r', 's', 't'};
  MessageInfo first_info;
  first_info.set_seq_num(1);
  delivery->Submit(first.data(), first.size(), first_info);
  std::fill(first.begin(), first.end(), 'X');
  first.clear();
  first_info.set_seq_num(99);
  {
    std::unique_lock<std::mutex> lk(mu);
    ASSERT_TRUE(cv.wait_for(lk, 2s, [&] { return received.size() == 1u; }));
    EXPECT_EQ(received[0], "first");
    EXPECT_EQ(seqs[0], 1u);
  }

  const std::vector<std::string> names = {"two", "three", "four", "five"};
  for (size_t i = 0; i < names.size(); ++i) {
    std::string payload = names[i];
    MessageInfo info;
    info.set_seq_num(static_cast<uint64_t>(i + 2));
    delivery->Submit(payload.data(), payload.size(), info);
    std::fill(payload.begin(), payload.end(), 'Z');
  }

  EXPECT_EQ(opts.stats->pending.load(), 2u);
  EXPECT_GE(opts.stats->peak_pending.load(), 2u);
  EXPECT_EQ(opts.stats->overflow.load(), 2u);

  gate.Release();
  {
    std::unique_lock<std::mutex> lk(mu);
    ASSERT_TRUE(cv.wait_for(lk, 2s, [&] { return received.size() == 3u; }));
  }
  delivery->Stop();

  ASSERT_EQ(received.size(), 3u);
  EXPECT_EQ(received[0], "first");
  EXPECT_EQ(received[1], "four");
  EXPECT_EQ(received[2], "five");
  EXPECT_EQ(seqs[1], 4u);
  EXPECT_EQ(seqs[2], 5u);
  EXPECT_EQ(opts.stats->delivered.load(), 3u);
  EXPECT_EQ(opts.stats->pending.load(), 0u);
  EXPECT_EQ(opts.stats->cancelled.load(), 0u);
}

using RawPtr = std::shared_ptr<message::RawMessage>;
using OwnedRawCallback = SubscriptionDelivery::OwnedRawCallback;

TEST(SubscriptionDeliveryTest, OwnedRawBestFitKeepsRetainedSmallFramesSmall) {
  DeliveryOptions opts;
  opts.mode = DeliveryMode::kIsolated;
  opts.stats = std::make_shared<DeliveryStats>();
  // Grow past the first allocation, retain a tiny frame, then request both
  // cached sizes. Both buffers fit the fourth request, only one is best-fit.
  constexpr std::array<size_t, 5> sizes{65536, 98304, 37, 65536, 98304};
  std::array<std::promise<RawPtr>, sizes.size()> frames;
  auto delivery = SubscriptionDelivery::Create(
      opts, OwnedRawCallback{[&](const void* data, size_t,
                                 const MessageInfo& info, RawPtr msg) {
        ASSERT_NE(msg, nullptr);
        EXPECT_EQ(data, msg->message.data());
        frames.at(info.seq_num()).set_value(std::move(msg));
      }});
  ASSERT_NE(delivery, nullptr);

  RawPtr retained;
  std::weak_ptr<message::RawMessage> first;
  std::array<uintptr_t, sizes.size()> addresses{};
  // Only the tiny sample stays pinned. All other last releases occur here.
  for (size_t i = 0; i < frames.size(); ++i) {
    SCOPED_TRACE(i);
    MessageInfo info;
    info.set_seq_num(i);
    const std::string payload(sizes[i], static_cast<char>('a' + i));
    auto ready = frames[i].get_future();
    delivery->Submit(payload.data(), payload.size(), info);
    ASSERT_EQ(ready.wait_for(2s), std::future_status::ready);
    auto msg = ready.get();
    ASSERT_NE(msg, nullptr);
    EXPECT_EQ(msg->message, payload);
    EXPECT_EQ(msg->timestamp, 0u);
    EXPECT_EQ(opts.stats->raw_buffer_reuses.load(), i < 3 ? 0u : i - 2);
    EXPECT_EQ(opts.stats->raw_payload_allocations.load(), std::min<size_t>(i + 1, 3));
    addresses[i] = reinterpret_cast<uintptr_t>(msg->message.data());
    msg->timestamp = i + 1;
    if (i == 0) first = msg;
    if (i == 2) retained = msg;
  }
  delivery->Stop();
  EXPECT_TRUE(first.expired());
  EXPECT_EQ(addresses[0], addresses[3]);
  EXPECT_EQ(addresses[1], addresses[4]);
  ASSERT_NE(retained, nullptr);
  EXPECT_LE(retained->message.capacity(), 256u);
  EXPECT_EQ(retained->message, std::string(37, 'c'));
  EXPECT_EQ(retained->timestamp, 3u);
}

TEST(SubscriptionDeliveryTest, OwnedRawDirectCallMasksAndRestoresInlineTiming) {
  using Delivery = SubscriptionDelivery;
  DeliveryOptions opts;
  opts.trace_timing = true;
  opts.stats = std::make_shared<DeliveryStats>();
  const OwnedRawCallback direct{
      [](const void*, size_t, const MessageInfo&, RawPtr msg) {
        EXPECT_EQ(msg, nullptr);
        EXPECT_EQ(Delivery::CurrentIngressNs(), 0);
        EXPECT_EQ(Delivery::CurrentTiming().ingress_ns, 0);
        Delivery::MarkParsed();
        EXPECT_EQ(Delivery::CurrentTiming().parsed_ns, 0);
        throw std::runtime_error("nested");
      }};
  auto outer = Delivery::Create(
      opts, OwnedRawCallback{[&](const void* data, size_t size,
                                 const MessageInfo& info, RawPtr msg) {
        EXPECT_EQ(msg, nullptr);
        const auto ingress = Delivery::CurrentIngressNs();
        EXPECT_GT(ingress, 0);
        EXPECT_THROW(direct(data, size, info), std::runtime_error);
        EXPECT_EQ(Delivery::CurrentIngressNs(), ingress);
        EXPECT_EQ(Delivery::CurrentTiming().ingress_ns, ingress);
        EXPECT_EQ(Delivery::CurrentTiming().parsed_ns, 0);
      }});
  ASSERT_NE(outer, nullptr);
  outer->Submit("x", 1, MessageInfo{});
  EXPECT_EQ(opts.stats->delivered.load(), 1u);
  EXPECT_EQ(opts.stats->raw_handoffs.load(), 0u);
  EXPECT_EQ(Delivery::CurrentIngressNs(), 0);
}

TEST(SubscriptionDeliveryTest, OwnedRawLatestCountsOnlySurvivingBuffers) {
  DeliveryOptions opts;
  opts.mode = DeliveryMode::kLatest;
  opts.lifespan_ms = 60000;
  opts.stats = std::make_shared<DeliveryStats>();
  const auto& stats = opts.stats;
  const std::string payload(512, 'x');
  std::shared_ptr<SubscriptionDelivery> delivery;
  auto submit = [&](uint64_t seq, uint64_t stamp) {
    MessageInfo info;
    info.set_seq_num(seq);
    info.set_send_time(stamp);
    delivery->Submit(payload.data(), payload.size(), info);
  };
  auto receive = [&](const void*, size_t, const MessageInfo& info, RawPtr msg) {
    ASSERT_NE(msg, nullptr);
    if (info.seq_num() != 0) {
      EXPECT_EQ(info.seq_num(), 4u);
      return;
    }
    // Reentrant submits cannot dispatch until this callback returns.
    // 3 and 4 reuse evicted buffers. Only 4 survives the stale submit.
    for (uint64_t i = 1; i <= 4; ++i) submit(i, WallNowNs());
    submit(5, 1);
    EXPECT_EQ(stats->pending.load(), 1u);
    EXPECT_EQ(stats->raw_buffer_reuses.load(), 0u);
    EXPECT_EQ(stats->raw_handoffs.load(), 1u);
  };
  delivery = SubscriptionDelivery::Create(opts, OwnedRawCallback{receive});
  ASSERT_NE(delivery, nullptr);
  submit(0, WallNowNs());
  EXPECT_TRUE(WaitAtomicEq(stats->delivered, 2));
  delivery->Stop();
  EXPECT_EQ(stats->overflow.load(), 3u);
  EXPECT_EQ(stats->expired.load(), 1u);
  EXPECT_EQ(stats->raw_handoffs.load(), 2u);
  EXPECT_EQ(stats->raw_handoff_bytes.load(), 2 * payload.size());
  // The initial callback, first queued frame, and first replacement all
  // allocate. Later replacements use storage returned by the eviction.
  EXPECT_EQ(stats->raw_payload_allocations.load(), 3u);
  EXPECT_EQ(stats->raw_buffer_reuses.load(), 1u);
}

TEST(SubscriptionDeliveryTest, LatestKeepsNewestWithoutCancellingRunning) {
  DeliveryOptions opts;
  opts.mode = DeliveryMode::kLatest;
  opts.stats = std::make_shared<DeliveryStats>();
  Gate gate;
  std::mutex mu;
  std::condition_variable cv;
  std::vector<std::string> received;
  bool first_finished = false;
  auto delivery = SubscriptionDelivery::Create(
      opts, [&](const void* data, size_t size, const MessageInfo&) {
        const std::string payload = PayloadToString(data, size);
        {
          std::lock_guard<std::mutex> lk(mu);
          received.push_back(payload);
          cv.notify_all();
        }
        if (payload == "first") {
          gate.Wait();
          std::lock_guard<std::mutex> lk(mu);
          first_finished = true;
          cv.notify_all();
        }
      });
  ASSERT_NE(delivery, nullptr);
  GateRelease release{gate};

  MessageInfo info;
  delivery->Submit("first", 5, info);
  {
    std::unique_lock<std::mutex> lk(mu);
    ASSERT_TRUE(cv.wait_for(lk, 2s, [&] { return received.size() == 1u; }));
  }

  delivery->Submit("a", 1, info);
  delivery->Submit("bb", 2, info);
  delivery->Submit("ccc", 3, info);
  EXPECT_EQ(opts.stats->pending.load(), 1u);

  gate.Release();
  {
    std::unique_lock<std::mutex> lk(mu);
    ASSERT_TRUE(cv.wait_for(
        lk, 2s, [&] { return received.size() == 2u && first_finished; }));
  }
  delivery->Stop();

  ASSERT_EQ(received.size(), 2u);
  EXPECT_EQ(received[0], "first");
  EXPECT_EQ(received[1], "ccc");
  EXPECT_GE(opts.stats->overflow.load(), 1u);
  EXPECT_EQ(opts.stats->delivered.load(), 2u);
  EXPECT_EQ(opts.stats->pending.load(), 0u);
}

TEST(SubscriptionDeliveryTest, ZeroLengthAndPayloadByteCap) {
  {
    DeliveryOptions opts;
    opts.mode = DeliveryMode::kIsolated;
    opts.stats = std::make_shared<DeliveryStats>();
    std::mutex mu;
    std::condition_variable cv;
    std::vector<size_t> sizes;
    auto delivery = SubscriptionDelivery::Create(
        opts, [&](const void*, size_t size, const MessageInfo&) {
          std::lock_guard<std::mutex> lk(mu);
          sizes.push_back(size);
          cv.notify_all();
        });
    ASSERT_NE(delivery, nullptr);
    MessageInfo info;
    delivery->Submit(nullptr, 0, info);
    {
      std::unique_lock<std::mutex> lk(mu);
      ASSERT_TRUE(cv.wait_for(lk, 2s, [&] { return sizes.size() == 1u; }));
    }
    delivery->Stop();
    ASSERT_EQ(sizes.size(), 1u);
    EXPECT_EQ(sizes[0], 0u);
    EXPECT_EQ(opts.stats->received.load(), 1u);
    EXPECT_EQ(opts.stats->delivered.load(), 1u);
    EXPECT_EQ(opts.stats->oversize.load(), 0u);
  }

  {
    DeliveryOptions opts;
    opts.mode = DeliveryMode::kIsolated;
    opts.max_bytes = 8;
    opts.stats = std::make_shared<DeliveryStats>();
    std::mutex mu;
    std::condition_variable cv;
    std::vector<std::string> received;
    auto delivery = SubscriptionDelivery::Create(
        opts, [&](const void* data, size_t size, const MessageInfo&) {
          std::lock_guard<std::mutex> lk(mu);
          received.push_back(PayloadToString(data, size));
          cv.notify_all();
        });
    ASSERT_NE(delivery, nullptr);
    MessageInfo info;
    const std::string exact = "12345678";
    delivery->Submit(exact.data(), exact.size(), info);
    {
      std::unique_lock<std::mutex> lk(mu);
      ASSERT_TRUE(cv.wait_for(lk, 2s, [&] { return received.size() == 1u; }));
    }
    const std::string over = "123456789";
    delivery->Submit(over.data(), over.size(), info);
    delivery->Stop();
    ASSERT_EQ(received.size(), 1u);
    EXPECT_EQ(received[0], exact);
    EXPECT_EQ(opts.stats->oversize.load(), 1u);
    EXPECT_EQ(opts.stats->delivered.load(), 1u);
  }

  {
    DeliveryOptions opts;
    opts.mode = DeliveryMode::kIsolated;
    opts.capacity = 8;
    opts.max_bytes = 8;
    opts.stats = std::make_shared<DeliveryStats>();
    Gate gate;
    std::mutex mu;
    std::condition_variable cv;
    std::vector<std::string> received;
    auto delivery = SubscriptionDelivery::Create(
        opts, [&](const void* data, size_t size, const MessageInfo&) {
          {
            std::lock_guard<std::mutex> lk(mu);
            received.push_back(PayloadToString(data, size));
            cv.notify_all();
          }
          gate.Wait();
        });
    ASSERT_NE(delivery, nullptr);
    GateRelease release{gate};
    MessageInfo info;
    delivery->Submit("a", 1, info);
    {
      std::unique_lock<std::mutex> lk(mu);
      ASSERT_TRUE(cv.wait_for(lk, 2s, [&] { return received.size() == 1u; }));
    }
    const std::string six_a = "123456";
    const std::string six_b = "abcdef";
    delivery->Submit(six_a.data(), six_a.size(), info);
    delivery->Submit(six_b.data(), six_b.size(), info);
    EXPECT_EQ(opts.stats->pending.load(), 1u);
    EXPECT_EQ(opts.stats->overflow.load(), 1u);
    EXPECT_EQ(opts.stats->oversize.load(), 0u);
    gate.Release();
    {
      std::unique_lock<std::mutex> lk(mu);
      ASSERT_TRUE(cv.wait_for(lk, 2s, [&] { return received.size() == 2u; }));
    }
    delivery->Stop();
    ASSERT_EQ(received.size(), 2u);
    EXPECT_EQ(received[0], "a");
    EXPECT_EQ(received[1], six_b);
  }
}

TEST(SubscriptionDeliveryTest, TtlIngressMissingFutureOverflowAndExpired) {
  DeliveryOptions opts;
  opts.mode = DeliveryMode::kIsolated;
  opts.lifespan_ms = 100;
  opts.source_clock_offset_ns = 1000000;  // +1 ms
  opts.stats = std::make_shared<DeliveryStats>();
  std::atomic<int> calls{0};
  auto delivery = SubscriptionDelivery::Create(
      opts, [&](const void*, size_t, const MessageInfo&) { ++calls; });
  ASSERT_NE(delivery, nullptr);
  MessageInfo info;

  const char payload = 'x';
  info.set_send_time(0);
  delivery->Submit(&payload, 1, info);

  info.set_send_time(WallNowNs() - 500000000LL);
  delivery->Submit(&payload, 1, info);

  info.set_send_time(WallNowNs() + 500000000LL);
  delivery->Submit(&payload, 1, info);

  info.set_send_time(static_cast<uint64_t>(
                         std::numeric_limits<int64_t>::max()) -
                     1000);
  delivery->Submit(&payload, 1, info);

  delivery->Stop();
  EXPECT_EQ(calls.load(), 0);
  EXPECT_EQ(opts.stats->invalid_time.load(), 3u);
  EXPECT_EQ(opts.stats->expired.load(), 1u);
  EXPECT_EQ(opts.stats->delivered.load(), 0u);
}

TEST(SubscriptionDeliveryTest, TtlOffsetCorrectionAndFutureTolerance) {
  auto expects_delivery = [](DeliveryOptions opts, uint64_t send_time) {
    opts.mode = DeliveryMode::kIsolated;
    opts.stats = std::make_shared<DeliveryStats>();
    std::mutex mu;
    std::condition_variable cv;
    bool received = false;
    auto delivery = SubscriptionDelivery::Create(
        opts, [&](const void*, size_t, const MessageInfo&) {
          std::lock_guard<std::mutex> lk(mu);
          received = true;
          cv.notify_all();
        });
    ASSERT_NE(delivery, nullptr);
    MessageInfo info;
    info.set_send_time(send_time);
    const char payload[] = "ok";
    delivery->Submit(payload, 2, info);
    {
      std::unique_lock<std::mutex> lk(mu);
      ASSERT_TRUE(cv.wait_for(lk, 2s, [&] { return received; }));
    }
    delivery->Stop();
    EXPECT_EQ(opts.stats->delivered.load(), 1u);
    EXPECT_EQ(opts.stats->expired.load(), 0u);
    EXPECT_EQ(opts.stats->invalid_time.load(), 0u);
  };

  {
    DeliveryOptions opts;
    opts.lifespan_ms = 100;
    opts.source_clock_offset_ns = 200000000;  // sender clock behind receiver
    expects_delivery(opts, WallNowNs() - 200000000LL);
  }
  {
    DeliveryOptions opts;
    opts.lifespan_ms = 100;
    opts.source_clock_offset_ns = -200000000;  // raw future becomes now
    expects_delivery(opts, WallNowNs() + 200000000LL);
  }
  {
    DeliveryOptions opts;
    opts.lifespan_ms = 100;
    opts.future_tolerance_ms = 500;
    expects_delivery(opts, WallNowNs() + 50000000LL);
  }
}

TEST(SubscriptionDeliveryTest, QueueAgeExpiryUsesSteadyClock) {
  DeliveryOptions opts;
  opts.mode = DeliveryMode::kIsolated;
  opts.capacity = 4;
  opts.max_queue_age_ms = 20;
  opts.stats = std::make_shared<DeliveryStats>();
  Gate gate;
  std::mutex mu;
  std::condition_variable cv;
  std::vector<std::string> received;
  auto delivery = SubscriptionDelivery::Create(
      opts, [&](const void* data, size_t size, const MessageInfo&) {
        const std::string payload = PayloadToString(data, size);
        {
          std::lock_guard<std::mutex> lk(mu);
          received.push_back(payload);
          cv.notify_all();
        }
        if (payload == "block") {
          gate.Wait();
        }
      });
  ASSERT_NE(delivery, nullptr);
  GateRelease release{gate};
  MessageInfo info;

  delivery->Submit("block", 5, info);
  {
    std::unique_lock<std::mutex> lk(mu);
    ASSERT_TRUE(cv.wait_for(lk, 2s, [&] { return received.size() == 1u; }));
  }
  delivery->Submit("stale", 5, info);
  std::this_thread::sleep_for(60ms);
  delivery->Submit("after", 5, info);
  gate.Release();
  {
    std::unique_lock<std::mutex> lk(mu);
    ASSERT_TRUE(cv.wait_for(lk, 2s, [&] { return received.size() == 2u; }));
  }
  delivery->Stop();
  ASSERT_EQ(received.size(), 2u);
  EXPECT_EQ(received[0], "block");
  EXPECT_EQ(received[1], "after");
  EXPECT_EQ(opts.stats->expired.load(), 1u);
  EXPECT_EQ(opts.stats->cancelled.load(), 0u);
}

TEST(SubscriptionDeliveryTest, TtlQueueExpiryAtDispatch) {
  DeliveryOptions opts;
  opts.mode = DeliveryMode::kIsolated;
  opts.capacity = 4;
  opts.lifespan_ms = 100;
  opts.stats = std::make_shared<DeliveryStats>();
  Gate gate;
  std::mutex mu;
  std::condition_variable cv;
  std::vector<std::string> received;
  auto delivery = SubscriptionDelivery::Create(
      opts, [&](const void* data, size_t size, const MessageInfo&) {
        {
          std::lock_guard<std::mutex> lk(mu);
          received.push_back(PayloadToString(data, size));
          cv.notify_all();
        }
        gate.Wait();
      });
  ASSERT_NE(delivery, nullptr);
  GateRelease release{gate};

  MessageInfo info;
  info.set_send_time(WallNowNs());
  delivery->Submit("block", 5, info);
  {
    std::unique_lock<std::mutex> lk(mu);
    ASSERT_TRUE(cv.wait_for(lk, 2s, [&] { return received.size() == 1u; }));
  }
  info.set_send_time(WallNowNs());
  delivery->Submit("expire", 6, info);
  std::this_thread::sleep_for(150ms);
  info.set_send_time(WallNowNs());
  delivery->Submit("after", 5, info);
  gate.Release();
  {
    std::unique_lock<std::mutex> lk(mu);
    ASSERT_TRUE(cv.wait_for(lk, 2s, [&] { return received.size() == 2u; }));
  }
  delivery->Stop();
  ASSERT_EQ(received.size(), 2u);
  EXPECT_EQ(received[0], "block");
  EXPECT_EQ(received[1], "after");
  EXPECT_EQ(opts.stats->expired.load(), 1u);
  EXPECT_EQ(opts.stats->invalid_time.load(), 0u);
  EXPECT_EQ(opts.stats->cancelled.load(), 0u);
}

TEST(SubscriptionDeliveryTest, CallbackExceptionIsolatedContinues) {
  DeliveryOptions opts;
  opts.mode = DeliveryMode::kIsolated;
  opts.stats = std::make_shared<DeliveryStats>();
  std::mutex mu;
  std::condition_variable cv;
  std::vector<std::string> received;
  auto delivery = SubscriptionDelivery::Create(
      opts, [&](const void* data, size_t size, const MessageInfo&) {
        const std::string payload = PayloadToString(data, size);
        if (payload == "boom") {
          throw std::runtime_error("intentional");
        }
        std::lock_guard<std::mutex> lk(mu);
        received.push_back(payload);
        cv.notify_all();
      });
  ASSERT_NE(delivery, nullptr);
  MessageInfo info;
  delivery->Submit("boom", 4, info);
  delivery->Submit("ok", 2, info);
  {
    std::unique_lock<std::mutex> lk(mu);
    ASSERT_TRUE(cv.wait_for(lk, 2s, [&] { return received.size() == 1u; }));
  }
  delivery->Stop();
  ASSERT_EQ(received.size(), 1u);
  EXPECT_EQ(received[0], "ok");
  EXPECT_EQ(opts.stats->exceptions.load(), 1u);
  EXPECT_EQ(opts.stats->delivered.load(), 1u);
}

TEST(SubscriptionDeliveryTest, InlineOptInCallbackExceptionCounted) {
  DeliveryOptions opts;
  opts.stats = std::make_shared<DeliveryStats>();
  EXPECT_TRUE(opts.Enabled());
  ASSERT_TRUE(opts.Valid());
  std::atomic<int> calls{0};
  std::vector<std::string> received;
  auto delivery = SubscriptionDelivery::Create(
      opts, [&](const void* data, size_t size, const MessageInfo&) {
        if (++calls == 1) {
          throw std::runtime_error("inline");
        }
        received.push_back(PayloadToString(data, size));
      });
  ASSERT_NE(delivery, nullptr);
  MessageInfo info;
  delivery->Submit("boom", 4, info);
  delivery->Submit("ok", 2, info);
  delivery->Stop();
  EXPECT_EQ(calls.load(), 2);
  ASSERT_EQ(received.size(), 1u);
  EXPECT_EQ(received[0], "ok");
  EXPECT_EQ(opts.stats->exceptions.load(), 1u);
  EXPECT_EQ(opts.stats->delivered.load(), 1u);
}

TEST(SubscriptionDeliveryTest, ExternalStopWaitsAndCancelsQueued) {
  DeliveryOptions opts;
  opts.mode = DeliveryMode::kIsolated;
  opts.capacity = 4;
  opts.stats = std::make_shared<DeliveryStats>();
  Gate gate;
  std::mutex mu;
  std::condition_variable cv;
  bool entered = false;
  bool finished = false;
  std::vector<std::string> received;
  auto delivery = SubscriptionDelivery::Create(
      opts, [&](const void* data, size_t size, const MessageInfo&) {
        {
          std::lock_guard<std::mutex> lk(mu);
          received.push_back(PayloadToString(data, size));
          entered = true;
          cv.notify_all();
        }
        gate.Wait();
        std::lock_guard<std::mutex> lk(mu);
        finished = true;
        cv.notify_all();
      });
  ASSERT_NE(delivery, nullptr);
  std::jthread stopper;
  GateRelease release{gate};

  MessageInfo info;
  delivery->Submit("running", 7, info);
  {
    std::unique_lock<std::mutex> lk(mu);
    ASSERT_TRUE(cv.wait_for(lk, 2s, [&] { return entered; }));
  }
  delivery->Submit("q1", 2, info);
  delivery->Submit("q2", 2, info);

  bool stop_done = false;
  stopper = std::jthread([&] {
    delivery->Stop();
    std::lock_guard<std::mutex> lk(mu);
    stop_done = true;
    cv.notify_all();
  });
  {
    std::unique_lock<std::mutex> lk(mu);
    EXPECT_FALSE(cv.wait_for(lk, 50ms, [&] { return stop_done; }));
  }
  gate.Release();
  {
    std::unique_lock<std::mutex> lk(mu);
    ASSERT_TRUE(cv.wait_for(lk, 2s, [&] { return stop_done; }));
    EXPECT_TRUE(finished);
  }
  stopper.join();

  ASSERT_EQ(received.size(), 1u);
  EXPECT_EQ(received[0], "running");
  EXPECT_EQ(opts.stats->delivered.load(), 1u);
  EXPECT_EQ(opts.stats->cancelled.load(), 2u);
  EXPECT_EQ(opts.stats->pending.load(), 0u);

  delivery->Submit("post", 4, info);
  delivery->Stop();
  EXPECT_EQ(received.size(), 1u);
}

TEST(SubscriptionDeliveryTest, DestructorStopsAndCancelsQueued) {
  DeliveryOptions opts;
  opts.mode = DeliveryMode::kIsolated;
  opts.capacity = 4;
  opts.stats = std::make_shared<DeliveryStats>();
  Gate gate;
  std::mutex mu;
  std::condition_variable cv;
  std::atomic<int> calls{0};
  bool entered = false;
  auto delivery = SubscriptionDelivery::Create(
      opts, [&](const void*, size_t, const MessageInfo&) {
        ++calls;
        {
          std::lock_guard<std::mutex> lk(mu);
          entered = true;
          cv.notify_all();
        }
        gate.Wait();
      });
  ASSERT_NE(delivery, nullptr);
  std::jthread resetter;
  GateRelease release{gate};

  MessageInfo info;
  delivery->Submit("running", 7, info);
  {
    std::unique_lock<std::mutex> lk(mu);
    ASSERT_TRUE(cv.wait_for(lk, 2s, [&] { return entered; }));
  }
  delivery->Submit("queued", 6, info);

  bool reset_done = false;
  resetter = std::jthread([&] {
    delivery.reset();
    std::lock_guard<std::mutex> lk(mu);
    reset_done = true;
    cv.notify_all();
  });
  {
    std::unique_lock<std::mutex> lk(mu);
    EXPECT_FALSE(cv.wait_for(lk, 50ms, [&] { return reset_done; }));
  }
  gate.Release();
  {
    std::unique_lock<std::mutex> lk(mu);
    ASSERT_TRUE(cv.wait_for(lk, 2s, [&] { return reset_done; }));
  }
  resetter.join();

  EXPECT_EQ(calls.load(), 1);
  EXPECT_EQ(opts.stats->cancelled.load(), 1u);
  EXPECT_EQ(opts.stats->pending.load(), 0u);
}

TEST(SubscriptionDeliveryTest, RouterFastSlowIsolationSameChannel) {
  HybridTransportRouter router("local");
  auto local = TransportRegistry::Instance()->GetBackend("local");
  ASSERT_NE(local, nullptr);
  const std::string ch = "/v11/delivery/fast_slow";

  DeliveryOptions slow_opts;
  slow_opts.mode = DeliveryMode::kIsolated;
  slow_opts.capacity = 8;
  slow_opts.stats = std::make_shared<DeliveryStats>();
  Gate slow_gate;
  std::mutex mu;
  std::condition_variable cv;
  std::vector<std::string> slow_received;
  std::vector<std::string> fast_received;
  bool slow_entered = false;
  ScopedSubscription slow_sub;
  ScopedSubscription fast_sub;
  GateRelease release{slow_gate};

  auto slow_id = router.SubscribeScoped(
      ch,
      [&](const void* data, size_t size, const MessageInfo&) {
        const std::string payload = PayloadToString(data, size);
        {
          std::lock_guard<std::mutex> lk(mu);
          slow_received.push_back(payload);
          if (payload == "one") {
            slow_entered = true;
          }
          cv.notify_all();
        }
        slow_gate.Wait();
      },
      TransportQos{}, nullptr, local, slow_opts);
  slow_sub.router = &router;
  slow_sub.id = slow_id;
  auto fast_id = router.SubscribeScoped(
      ch,
      [&](const void* data, size_t size, const MessageInfo&) {
        std::lock_guard<std::mutex> lk(mu);
        fast_received.push_back(PayloadToString(data, size));
        cv.notify_all();
      },
      local);
  fast_sub.router = &router;
  fast_sub.id = fast_id;
  ASSERT_GT(slow_id, 0u);
  ASSERT_GT(fast_id, 0u);

  MessageInfo info;
  info.set_seq_num(1);
  EXPECT_TRUE(router.PublishOnBackend(local, ch, "one", 3, info));
  {
    std::unique_lock<std::mutex> lk(mu);
    ASSERT_TRUE(cv.wait_for(lk, 2s, [&] {
      return slow_entered && fast_received.size() == 1u;
    }));
  }
  info.set_seq_num(2);
  EXPECT_TRUE(router.PublishOnBackend(local, ch, "two", 3, info));
  {
    std::unique_lock<std::mutex> lk(mu);
    ASSERT_TRUE(cv.wait_for(lk, 2s,
                            [&] { return fast_received.size() == 2u; }));
    EXPECT_EQ(slow_received.size(), 1u);
  }
  slow_gate.Release();
  {
    std::unique_lock<std::mutex> lk(mu);
    ASSERT_TRUE(cv.wait_for(lk, 2s,
                            [&] { return slow_received.size() == 2u; }));
  }
  router.UnsubscribeScoped(slow_id);
  slow_sub.id = 0;
  EXPECT_EQ(slow_opts.stats->delivered.load(), 2u);
  EXPECT_EQ(slow_received[0], "one");
  EXPECT_EQ(slow_received[1], "two");
  EXPECT_EQ(fast_received[0], "one");
  EXPECT_EQ(fast_received[1], "two");
}

TEST(SubscriptionDeliveryTest, RouterInvalidOptionsAndDefaultInline) {
  HybridTransportRouter router("local");
  auto local = TransportRegistry::Instance()->GetBackend("local");
  ASSERT_NE(local, nullptr);
  const std::string ch = "/v11/delivery/default_inline";

  DeliveryOptions invalid_mode;
  invalid_mode.mode = static_cast<DeliveryMode>(7);
  EXPECT_EQ(router.SubscribeScoped(ch,
                                   [](const void*, size_t,
                                      const MessageInfo&) {},
                                   TransportQos{}, nullptr, local,
                                   invalid_mode),
            0u);
  DeliveryOptions invalid_queue_age;
  invalid_queue_age.max_queue_age_ms = 1;
  EXPECT_EQ(router.SubscribeScoped(ch,
                                   [](const void*, size_t,
                                      const MessageInfo&) {},
                                   TransportQos{}, nullptr, local,
                                   invalid_queue_age),
            0u);

  ScopedSubscription sub;
  std::vector<std::string> received;
  auto id = router.SubscribeScoped(
      ch,
      [&](const void* data, size_t size, const MessageInfo&) {
        received.push_back(PayloadToString(data, size));
      },
      TransportQos{}, nullptr, local, DeliveryOptions{});
  sub.router = &router;
  sub.id = id;
  ASSERT_GT(id, 0u);

  MessageInfo info;
  EXPECT_TRUE(router.PublishOnBackend(local, ch, "sync", 4, info));
  ASSERT_EQ(received.size(), 1u);
  EXPECT_EQ(received[0], "sync");
}

TEST(SubscriptionDeliveryTest, RouterSelfUnsubscribeCancelsPendingNoDeadlock) {
  HybridTransportRouter router("local");
  auto local = TransportRegistry::Instance()->GetBackend("local");
  ASSERT_NE(local, nullptr);
  const std::string ch = "/v11/delivery/self_unsub";

  DeliveryOptions opts;
  opts.mode = DeliveryMode::kIsolated;
  opts.capacity = 4;
  opts.stats = std::make_shared<DeliveryStats>();
  Gate gate;
  std::mutex mu;
  std::condition_variable cv;
  std::vector<std::string> received;
  bool entered = false;
  bool unsub_done = false;
  std::atomic<HybridTransportRouter::SubscriptionId> self_id{0};
  ScopedSubscription sub;
  GateRelease release{gate};

  auto id = router.SubscribeScoped(
      ch,
      [&](const void* data, size_t size, const MessageInfo&) {
        const std::string payload = PayloadToString(data, size);
        {
          std::lock_guard<std::mutex> lk(mu);
          received.push_back(payload);
          if (payload == "first") {
            entered = true;
          }
          cv.notify_all();
        }
        if (payload == "first") {
          gate.Wait();
          router.UnsubscribeScoped(self_id.load());
          std::lock_guard<std::mutex> lk(mu);
          unsub_done = true;
          cv.notify_all();
        }
      },
      TransportQos{}, nullptr, local, opts);
  sub.router = &router;
  sub.id = id;
  ASSERT_GT(id, 0u);
  self_id.store(id);

  MessageInfo info;
  EXPECT_TRUE(router.PublishOnBackend(local, ch, "first", 5, info));
  {
    std::unique_lock<std::mutex> lk(mu);
    ASSERT_TRUE(cv.wait_for(lk, 2s, [&] { return entered; }));
  }
  EXPECT_TRUE(router.PublishOnBackend(local, ch, "second", 6, info));
  gate.Release();
  {
    std::unique_lock<std::mutex> lk(mu);
    ASSERT_TRUE(cv.wait_for(lk, 2s, [&] { return unsub_done; }));
  }
  EXPECT_TRUE(WaitAtomicEq(opts.stats->delivered, 1));
  ASSERT_EQ(received.size(), 1u);
  EXPECT_EQ(received[0], "first");
  EXPECT_EQ(opts.stats->cancelled.load(), 1u);
  EXPECT_EQ(opts.stats->pending.load(), 0u);
}

TEST(SubscriptionDeliveryTest, RouterExternalUnsubscribeWaitsForInFlight) {
  HybridTransportRouter router("local");
  auto local = TransportRegistry::Instance()->GetBackend("local");
  ASSERT_NE(local, nullptr);
  const std::string ch = "/v11/delivery/external_unsub";

  DeliveryOptions opts;
  opts.mode = DeliveryMode::kIsolated;
  opts.stats = std::make_shared<DeliveryStats>();
  Gate gate;
  std::mutex mu;
  std::condition_variable cv;
  std::vector<std::string> received;
  bool entered = false;
  ScopedSubscription sub;
  std::jthread unsubber;
  GateRelease release{gate};

  auto id = router.SubscribeScoped(
      ch,
      [&](const void* data, size_t size, const MessageInfo&) {
        {
          std::lock_guard<std::mutex> lk(mu);
          received.push_back(PayloadToString(data, size));
          entered = true;
          cv.notify_all();
        }
        gate.Wait();
      },
      TransportQos{}, nullptr, local, opts);
  sub.router = &router;
  sub.id = id;
  ASSERT_GT(id, 0u);

  MessageInfo info;
  EXPECT_TRUE(router.PublishOnBackend(local, ch, "first", 5, info));
  {
    std::unique_lock<std::mutex> lk(mu);
    ASSERT_TRUE(cv.wait_for(lk, 2s, [&] { return entered; }));
  }
  bool done = false;
  unsubber = std::jthread([&] {
    router.UnsubscribeScoped(id);
    std::lock_guard<std::mutex> lk(mu);
    done = true;
    cv.notify_all();
  });
  {
    std::unique_lock<std::mutex> lk(mu);
    EXPECT_FALSE(cv.wait_for(lk, 50ms, [&] { return done; }));
  }
  gate.Release();
  {
    std::unique_lock<std::mutex> lk(mu);
    ASSERT_TRUE(cv.wait_for(lk, 2s, [&] { return done; }));
  }
  unsubber.join();
  sub.id = 0;

  ASSERT_EQ(received.size(), 1u);
  EXPECT_EQ(received[0], "first");
  EXPECT_EQ(opts.stats->delivered.load(), 1u);

  EXPECT_TRUE(router.PublishOnBackend(local, ch, "after", 5, info));
  EXPECT_EQ(received.size(), 1u);
}

TEST(SubscriptionDeliveryTest, RouterExpiredReplayFilteredAtIngress) {
  HybridTransportRouter router("local");
  auto local = TransportRegistry::Instance()->GetBackend("local");
  ASSERT_NE(local, nullptr);
  const std::string ch = "/v11/delivery/old_replay";

  TransportQos qos;
  qos.durability = QosDurability::kTransientLocal;
  qos.depth = 2;
  ASSERT_TRUE(router.ConfigurePublisher(ch, qos, local));

  MessageInfo old_info;
  old_info.set_seq_num(1);
  old_info.set_send_time(WallNowNs() - 5000000000LL);
  EXPECT_TRUE(router.PublishOnBackend(local, ch, "old", 3, old_info));
  MessageInfo fresh_info;
  fresh_info.set_seq_num(2);
  fresh_info.set_send_time(WallNowNs());
  EXPECT_TRUE(router.PublishOnBackend(local, ch, "fresh", 5, fresh_info));

  DeliveryOptions opts;
  opts.mode = DeliveryMode::kIsolated;
  opts.lifespan_ms = 500;
  opts.stats = std::make_shared<DeliveryStats>();
  std::mutex mu;
  std::condition_variable cv;
  std::vector<std::string> received;
  ScopedSubscription sub;
  auto id = router.SubscribeScoped(
      ch,
      [&](const void* data, size_t size, const MessageInfo&) {
        std::lock_guard<std::mutex> lk(mu);
        received.push_back(PayloadToString(data, size));
        cv.notify_all();
      },
      qos, nullptr, local, opts);
  sub.router = &router;
  sub.id = id;
  ASSERT_GT(id, 0u);

  {
    std::unique_lock<std::mutex> lk(mu);
    ASSERT_TRUE(cv.wait_for(lk, 2s, [&] { return !received.empty(); }));
  }
  EXPECT_EQ(opts.stats->expired.load(), 1u);
  EXPECT_EQ(opts.stats->invalid_time.load(), 0u);
  ASSERT_EQ(received.size(), 1u);
  EXPECT_EQ(received[0], "fresh");

  router.UnsubscribeScoped(id);
  sub.id = 0;
  EXPECT_EQ(opts.stats->delivered.load(), 1u);
  router.ReleasePublisher(ch, local);
}

TEST(SubscriptionDeliveryTest, PooledScaleBoundedThreadsAndFairness) {
  constexpr size_t kSubs = 256;
  const int threads_before = CountProcessThreads();

  std::vector<std::atomic<uint64_t>> delivered(kSubs);
  for (auto& count : delivered) {
    count.store(0, std::memory_order_relaxed);
  }
  std::mutex mu;
  std::condition_variable cv;
  std::set<std::thread::id> callback_threads;
  std::vector<std::shared_ptr<SubscriptionDelivery>> deliveries(kSubs);
  for (size_t i = 0; i < kSubs; ++i) {
    DeliveryOptions opts;
    opts.mode = (i % 2 == 0) ? DeliveryMode::kIsolated : DeliveryMode::kLatest;
    opts.capacity = 8;
    deliveries[i] = SubscriptionDelivery::Create(
        opts, [&, i](const void*, size_t, const MessageInfo&) {
          {
            std::lock_guard<std::mutex> lk(mu);
            callback_threads.insert(std::this_thread::get_id());
            delivered[i].fetch_add(1, std::memory_order_relaxed);
            cv.notify_all();
          }
        });
    ASSERT_NE(deliveries[i], nullptr) << "subscription " << i;
  }
  for (size_t i = 0; i < kSubs; ++i) {
    uint64_t token = i;
    MessageInfo info;
    info.set_seq_num(static_cast<uint64_t>(i + 1));
    deliveries[i]->Submit(&token, sizeof(token), info);
  }
  bool all_delivered = false;
  {
    std::unique_lock<std::mutex> lk(mu);
    all_delivered = cv.wait_for(lk, 10s, [&] {
      for (size_t i = 0; i < kSubs; ++i) {
        if (delivered[i].load(std::memory_order_relaxed) != 1u) {
          return false;
        }
      }
      return true;
    });
  }
  ASSERT_TRUE(all_delivered);
  const size_t worker_count = SubscriptionDelivery::WorkerCount();
  EXPECT_GE(worker_count, 2u);
  EXPECT_LE(worker_count, 8u);
  const int threads_after = CountProcessThreads();
  size_t distinct_callback_threads = 0;
  {
    std::lock_guard<std::mutex> lk(mu);
    distinct_callback_threads = callback_threads.size();
  }
  const int thread_growth =
      (threads_before >= 0 && threads_after >= 0)
          ? (threads_after - threads_before)
          : 0;
  std::cout << "[scale] subscriptions=" << kSubs
            << " worker_count=" << worker_count
            << " threads_before=" << threads_before
            << " threads_after=" << threads_after
            << " thread_growth=" << thread_growth
            << " distinct_callback_threads=" << distinct_callback_threads
            << std::endl;
  EXPECT_GE(thread_growth, 0);
  EXPECT_LE(thread_growth, 8 + 2);
  EXPECT_LE(distinct_callback_threads, 8u);
  EXPECT_LE(distinct_callback_threads, worker_count);
}

TEST(SubscriptionDeliveryTest, FifoNoConcurrentProcessingMultiProducer) {
  constexpr uint32_t kProducers = 4;
  constexpr uint32_t kPerProducer = 250;
  constexpr uint64_t kTotal = kProducers * kPerProducer;

  DeliveryOptions opts;
  opts.mode = DeliveryMode::kIsolated;
  opts.capacity = 4096;
  opts.stats = std::make_shared<DeliveryStats>();
  std::mutex mu;
  std::condition_variable cv;
  std::atomic<int> in_callback{0};
  std::atomic<uint64_t> concurrent_violations{0};
  std::atomic<uint64_t> order_violations{0};
  std::vector<uint64_t> last_seq(kProducers, 0);
  std::vector<bool> seen(kProducers, false);
  std::vector<uint64_t> received(kProducers, 0);
  uint64_t total_received = 0;

  auto delivery = SubscriptionDelivery::Create(
      opts, [&](const void* data, size_t size, const MessageInfo&) {
        if (in_callback.fetch_add(1, std::memory_order_acq_rel) != 0) {
          concurrent_violations.fetch_add(1, std::memory_order_relaxed);
        }
        uint64_t packed = 0;
        if (data != nullptr && size == sizeof(packed)) {
          std::memcpy(&packed, data, sizeof(packed));
          const uint32_t producer = static_cast<uint32_t>(packed >> 32);
          const uint32_t seq = static_cast<uint32_t>(packed & 0xffffffffu);
          std::lock_guard<std::mutex> lk(mu);
          if (producer < kProducers) {
            if (seen[producer] && seq <= last_seq[producer]) {
              order_violations.fetch_add(1, std::memory_order_relaxed);
            }
            seen[producer] = true;
            last_seq[producer] = seq;
            ++received[producer];
          }
          ++total_received;
          cv.notify_all();
        }
        std::this_thread::yield();
        in_callback.fetch_sub(1, std::memory_order_acq_rel);
      });
  ASSERT_NE(delivery, nullptr) << "opts valid";

  std::vector<std::jthread> producers;
  for (uint32_t p = 0; p < kProducers; ++p) {
    producers.emplace_back([&, p] {
      for (uint32_t seq = 1; seq <= kPerProducer; ++seq) {
        const uint64_t packed =
            (static_cast<uint64_t>(p) << 32) | static_cast<uint64_t>(seq);
        MessageInfo info;
        info.set_seq_num(packed);
        delivery->Submit(&packed, sizeof(packed), info);
      }
    });
  }
  for (auto& producer : producers) {
    producer.join();
  }
  bool all_received = false;
  {
    std::unique_lock<std::mutex> lk(mu);
    all_received = cv.wait_for(lk, 10s, [&] { return total_received == kTotal; });
  }
  ASSERT_TRUE(all_received);
  delivery->Stop();

  EXPECT_EQ(concurrent_violations.load(), 0u);
  EXPECT_EQ(order_violations.load(), 0u);
  EXPECT_EQ(total_received, kTotal);
  for (uint32_t p = 0; p < kProducers; ++p) {
    EXPECT_EQ(received[p], kPerProducer);
  }
  EXPECT_EQ(opts.stats->delivered.load(), kTotal);
  EXPECT_EQ(opts.stats->overflow.load(), 0u);
  EXPECT_EQ(opts.stats->pending.load(), 0u);
}

TEST(SubscriptionDeliveryTest, ReentrantSubmitAndDestructionWithPending) {
  {
    DeliveryOptions opts;
    opts.mode = DeliveryMode::kIsolated;
    opts.capacity = 8;
    opts.stats = std::make_shared<DeliveryStats>();
    std::mutex mu;
    std::condition_variable cv;
    std::vector<std::string> received;
    std::shared_ptr<SubscriptionDelivery> delivery;
    delivery = SubscriptionDelivery::Create(
        opts, [&](const void* data, size_t size, const MessageInfo&) {
          const std::string payload = PayloadToString(data, size);
          {
            std::lock_guard<std::mutex> lk(mu);
            received.push_back(payload);
            cv.notify_all();
          }
          if (payload == "seed") {
            const std::string nested = "reentrant";
            MessageInfo info;
            info.set_seq_num(2);
            delivery->Submit(nested.data(), nested.size(), info);
          }
        });
    ASSERT_NE(delivery, nullptr);
    const std::string seed = "seed";
    MessageInfo info;
    info.set_seq_num(1);
    delivery->Submit(seed.data(), seed.size(), info);
    {
      std::unique_lock<std::mutex> lk(mu);
      ASSERT_TRUE(cv.wait_for(lk, 2s, [&] { return received.size() == 2u; }));
    }
    delivery->Stop();
    ASSERT_EQ(received.size(), 2u);
    EXPECT_EQ(received[0], "seed");
    EXPECT_EQ(received[1], "reentrant");
    EXPECT_EQ(opts.stats->delivered.load(), 2u);
    EXPECT_EQ(opts.stats->pending.load(), 0u);
  }

  {
    DeliveryOptions opts;
    opts.mode = DeliveryMode::kIsolated;
    opts.capacity = 4;
    opts.stats = std::make_shared<DeliveryStats>();
    Gate gate;
    std::mutex mu;
    std::condition_variable cv;
    bool entered = false;
    bool finished = false;
    bool reset_done = false;
    std::atomic<int> calls{0};
    auto delivery = SubscriptionDelivery::Create(
        opts, [&](const void*, size_t, const MessageInfo&) {
          ++calls;
          {
            std::lock_guard<std::mutex> lk(mu);
            entered = true;
            cv.notify_all();
          }
          gate.Wait();
          {
            std::lock_guard<std::mutex> lk(mu);
            finished = true;
            cv.notify_all();
          }
        });
    ASSERT_NE(delivery, nullptr);
    GateRelease release{gate};
    MessageInfo info;
    delivery->Submit("running", 7, info);
    {
      std::unique_lock<std::mutex> lk(mu);
      ASSERT_TRUE(cv.wait_for(lk, 2s, [&] { return entered; }));
    }
    delivery->Submit("q1", 2, info);
    delivery->Submit("q2", 2, info);
    EXPECT_EQ(opts.stats->pending.load(), 2u);

    std::jthread resetter([&] {
      delivery.reset();
      {
        std::lock_guard<std::mutex> lk(mu);
        reset_done = true;
        cv.notify_all();
      }
    });
    {
      std::unique_lock<std::mutex> lk(mu);
      EXPECT_FALSE(cv.wait_for(lk, 50ms, [&] { return reset_done; }));
    }
    gate.Release();
    {
      std::unique_lock<std::mutex> lk(mu);
      ASSERT_TRUE(cv.wait_for(lk, 2s, [&] { return reset_done; }));
      EXPECT_TRUE(finished);
    }
    resetter.join();
    EXPECT_EQ(calls.load(), 1);
    EXPECT_EQ(opts.stats->delivered.load(), 1u);
    EXPECT_EQ(opts.stats->cancelled.load(), 2u);
    EXPECT_EQ(opts.stats->pending.load(), 0u);
  }
}

TEST(SubscriptionDeliveryTest,
     SelfStopLastPublisherReferenceDoesNotWaitAgain) {
  auto state = std::make_shared<SelfStopState>();
  DeliveryOptions opts;
  opts.mode = DeliveryMode::kIsolated;
  opts.capacity = 4;
  opts.stats = std::make_shared<DeliveryStats>();
  std::shared_ptr<SubscriptionDelivery> delivery = SubscriptionDelivery::Create(
      opts, [state](const void*, size_t, const MessageInfo&) {
        std::weak_ptr<SubscriptionDelivery> weak;
        {
          std::lock_guard<std::mutex> lk(state->mu);
          state->callback_started = true;
          weak = state->weak_delivery;
        }
        auto self = weak.lock();
        const bool locked = self != nullptr;
        if (self != nullptr) {
          self->Stop();
        }
        self.reset();
        {
          std::lock_guard<std::mutex> lk(state->mu);
          state->self_locked = locked;
          state->self_stopped = true;
          state->cv.notify_all();
        }
        std::unique_lock<std::mutex> lk(state->mu);
        state->cv.wait_for(lk, 3s, [&] { return state->release_gate; });
        state->callback_done = true;
        state->cv.notify_all();
      });
  ASSERT_NE(delivery, nullptr);
  {
    std::lock_guard<std::mutex> lk(state->mu);
    state->weak_delivery = delivery;
  }

  struct PublisherCleanup {
    std::shared_ptr<SelfStopState> state;
    std::jthread* publisher;
    ~PublisherCleanup() {
      {
        std::lock_guard<std::mutex> lk(state->mu);
        state->release_gate = true;
        state->cv.notify_all();
      }
      if (publisher != nullptr && publisher->joinable()) {
        publisher->join();
      }
      std::unique_lock<std::mutex> lk(state->mu);
      state->cv.wait_for(lk, 3s, [&] {
        return !state->callback_started || state->callback_done;
      });
    }
  };

  std::jthread publisher;
  PublisherCleanup cleanup{state, &publisher};

  MessageInfo info;
  delivery->Submit("one", 3, info);
  {
    std::unique_lock<std::mutex> lk(state->mu);
    ASSERT_TRUE(
        state->cv.wait_for(lk, 2s, [&] { return state->self_stopped; }));
    ASSERT_TRUE(state->self_locked);
  }

  publisher = std::jthread([snapshot = std::move(delivery),
                            state]() mutable {
    snapshot.reset();
    {
      std::lock_guard<std::mutex> lk(state->mu);
      state->publisher_released = true;
      state->cv.notify_all();
    }
  });

  bool dropped_in_time = false;
  bool callback_still_active = false;
  {
    std::unique_lock<std::mutex> lk(state->mu);
    dropped_in_time = state->cv.wait_for(lk, 500ms, [&] {
      return state->publisher_released && state->weak_delivery.expired();
    });
    callback_still_active = !state->callback_done;
  }
  {
    std::lock_guard<std::mutex> lk(state->mu);
    state->release_gate = true;
    state->cv.notify_all();
  }
  bool callback_finished = false;
  {
    std::unique_lock<std::mutex> lk(state->mu);
    callback_finished =
        state->cv.wait_for(lk, 3s, [&] { return state->callback_done; });
  }
  if (publisher.joinable()) {
    publisher.join();
  }
  EXPECT_TRUE(dropped_in_time);
  EXPECT_TRUE(callback_still_active);
  EXPECT_TRUE(callback_finished);
  EXPECT_TRUE(state->weak_delivery.expired());
}

TEST(SubscriptionDeliveryTest, ManySlowSubscriptionsDoNotStarveFastAfterWarmup) {
  constexpr size_t kSlowSubs = 32;
  constexpr uint64_t kFastMsgs = 16;
  constexpr auto kProducerPeriod = 20ms;

  std::mutex mu;
  std::condition_variable cv;
  std::vector<std::atomic<uint64_t>> slow_delivered(kSlowSubs);
  for (auto& count : slow_delivered) {
    count.store(0, std::memory_order_relaxed);
  }
  std::atomic<bool> stop{false};
  std::atomic<uint64_t> slow_submits{0};
  std::vector<std::shared_ptr<SubscriptionDelivery>> slow(kSlowSubs);
  for (size_t i = 0; i < kSlowSubs; ++i) {
    DeliveryOptions opts;
    opts.mode = DeliveryMode::kIsolated;
    opts.capacity = 4;
    slow[i] = SubscriptionDelivery::Create(
        opts, [&, i](const void*, size_t, const MessageInfo&) {
          {
            std::lock_guard<std::mutex> lk(mu);
            slow_delivered[i].fetch_add(1, std::memory_order_relaxed);
            cv.notify_all();
          }
          std::this_thread::sleep_for(10ms);
        });
    ASSERT_NE(slow[i], nullptr) << "slow subscription " << i;
  }

  DeliveryOptions fast_opts;
  fast_opts.mode = DeliveryMode::kIsolated;
  fast_opts.capacity = 64;
  std::atomic<uint64_t> fast_delivered{0};
  std::shared_ptr<SubscriptionDelivery> fast = SubscriptionDelivery::Create(
      fast_opts, [&](const void*, size_t, const MessageInfo&) {
        {
          std::lock_guard<std::mutex> lk(mu);
          fast_delivered.fetch_add(1, std::memory_order_relaxed);
          cv.notify_all();
        }
      });
  ASSERT_NE(fast, nullptr);

  std::jthread producer;
  StopJoinGuard stop_join{stop, producer};
  producer = std::jthread([&] {
    MessageInfo info;
    uint64_t seq = 0;
    while (!stop.load(std::memory_order_acquire)) {
      info.set_seq_num(seq++);
      for (size_t i = 0; i < kSlowSubs && !stop.load(std::memory_order_acquire);
           ++i) {
        const uint64_t token = i;
        slow[i]->Submit(&token, sizeof(token), info);
        slow_submits.fetch_add(1, std::memory_order_relaxed);
      }
      std::this_thread::sleep_for(kProducerPeriod);
    }
  });

  bool warmed_up = false;
  {
    std::unique_lock<std::mutex> lk(mu);
    warmed_up = cv.wait_for(lk, 10s, [&] {
      for (size_t i = 0; i < kSlowSubs; ++i) {
        if (slow_delivered[i].load(std::memory_order_relaxed) < 2u) {
          return false;
        }
      }
      return true;
    });
  }
  ASSERT_TRUE(warmed_up);

  const auto fast_start = std::chrono::steady_clock::now();
  for (uint64_t j = 0; j < kFastMsgs; ++j) {
    uint64_t token = j;
    MessageInfo info;
    info.set_seq_num(j + 1);
    fast->Submit(&token, sizeof(token), info);
  }
  bool fast_done = false;
  {
    std::unique_lock<std::mutex> lk(mu);
    fast_done = cv.wait_for(lk, 5s, [&] {
      return fast_delivered.load(std::memory_order_relaxed) == kFastMsgs;
    });
  }
  const int64_t fast_elapsed_ms =
      std::chrono::duration_cast<std::chrono::milliseconds>(
          std::chrono::steady_clock::now() - fast_start)
          .count();
  uint64_t slow_total = 0;
  for (size_t i = 0; i < kSlowSubs; ++i) {
    slow_total += slow_delivered[i].load(std::memory_order_relaxed);
  }
  std::cout << "[fairness] slow_subs=" << kSlowSubs
            << " slow_submits=" << slow_submits.load()
            << " slow_delivered=" << slow_total
            << " fast_required=" << kFastMsgs
            << " fast_delivered=" << fast_delivered.load()
            << " fast_elapsed_ms=" << fast_elapsed_ms << std::endl;
  stop.store(true, std::memory_order_release);
  producer.join();
  slow.clear();
  fast.reset();
  ASSERT_TRUE(fast_done);
  EXPECT_EQ(fast_delivered.load(), kFastMsgs);
  EXPECT_GE(slow_total, 2u * kSlowSubs);
}

}  // namespace
}  // namespace transport
}  // namespace cyber
}  // namespace apollo
