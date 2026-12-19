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

#ifdef __linux__
#include <sched.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdlib>
#include <future>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "cyber/transport/backend/delivery_time.h"
#include "cyber/transport/backend/subscription_delivery.h"
#include "tests/worker_exit_probe.h"

namespace apollo {
namespace cyber {
namespace transport {
namespace {

using namespace std::chrono_literals;
using Delivery = SubscriptionDelivery;

DeliveryOptions Dedicated() {
  DeliveryOptions options;
  options.mode = DeliveryMode::kDedicated;
  options.stats = std::make_shared<DeliveryStats>();
  return options;
}

class Signal {
 public:
  void Notify() {
    std::lock_guard lock(mutex_);
    ++count_;
    cv_.notify_all();
  }

  bool Wait(size_t count = 1, std::chrono::seconds timeout = 2s) {
    std::unique_lock lock(mutex_);
    return cv_.wait_for(lock, timeout, [&] { return count_ >= count; });
  }

 private:
  std::mutex mutex_;
  std::condition_variable cv_;
  size_t count_ = 0;
};

// Declare after the subscriptions so even a fatal assertion unblocks them
// before their destructors wait for the callbacks.
struct ReleaseOnExit {
  Signal& signal;
  ~ReleaseOnExit() { signal.Notify(); }
};

void ExpectNoTiming() {
  const auto t = Delivery::CurrentTiming();
  EXPECT_EQ(t.ingress_ns, 0);
  EXPECT_EQ(t.copied_ns, 0);
  EXPECT_EQ(t.enqueued_ns, 0);
  EXPECT_EQ(t.dequeued_ns, 0);
  EXPECT_EQ(t.parsed_ns, 0);
  EXPECT_EQ(t.ingress_cpu, -1);
}

TEST(DedicatedDeliveryTest, WorkerOptionsRequireExplicitDedicatedMode) {
  const auto noop = [](const void*, size_t, const MessageInfo&) {};
  DeliveryOptions options;
  EXPECT_EQ(options.worker_thread.cpu, -1);
  EXPECT_EQ(options.worker_thread.fifo_priority, 0);
  EXPECT_FALSE(options.trace_timing);
  options.trace_timing = true;
  EXPECT_TRUE(options.Enabled());
  options.trace_timing = false;
  for (const auto mode : {DeliveryMode::kInline, DeliveryMode::kAuto,
                          DeliveryMode::kLatest, DeliveryMode::kIsolated}) {
    options.mode = mode;
    for (const auto settings : {ThreadSettings{0, 0}, ThreadSettings{-1, 1}}) {
      options.worker_thread = settings;
      EXPECT_TRUE(options.Enabled());
      EXPECT_FALSE(options.Valid());
      EXPECT_EQ(Delivery::Create(options, noop), nullptr);
    }
  }

  options = Dedicated();
  EXPECT_TRUE(options.Valid());
  for (const auto settings : {ThreadSettings{-2, 0}, ThreadSettings{-1, -1},
                              ThreadSettings{-1, 100}}) {
    options.worker_thread = settings;
    EXPECT_FALSE(options.Valid());
    EXPECT_EQ(Delivery::Create(options, noop), nullptr);
  }
  // Validate the boundary without ever requesting a real-time thread.
  options.worker_thread = {-1, 99};
  EXPECT_TRUE(options.Valid());
}

#ifdef __linux__
TEST(DedicatedDeliveryTest, WorkerSetupFailureRejectsCreation) {
  // A CPU outside the caller's mask may still be usable (e.g. taskset).
  // Probe a single bit in a disposable thread, independently of ThreadSettings.
  auto options = Dedicated();
  options.worker_thread.cpu = CPU_SETSIZE - 1;
  ASSERT_TRUE(options.Valid());
  bool available = false;
  std::thread probe([&] {
    cpu_set_t mask{};
    CPU_SET(options.worker_thread.cpu, &mask);
    available = sched_setaffinity(0, sizeof(mask), &mask) == 0;
  });
  probe.join();
  if (available) GTEST_SKIP() << "The highest representable CPU is usable";
  // Zero in a fresh process. Shuffling may have already started the pool.
  const auto workers_before = Delivery::WorkerCount();
  EXPECT_EQ(
      Delivery::Create(options, [](const void*, size_t, const MessageInfo&) {}),
      nullptr);
  EXPECT_EQ(Delivery::WorkerCount(), workers_before);
}

TEST(DedicatedDeliveryTest, AffinityAppliesOnlyToWorkerAndTraceUsesSubmitCpu) {
  cpu_set_t allowed{};
  ASSERT_EQ(sched_getaffinity(0, sizeof(allowed), &allowed), 0);
  int first = -1, last = -1;
  for (int i = 0; i < CPU_SETSIZE; ++i) {
    if (!CPU_ISSET(i, &allowed)) continue;
    if (first < 0) first = i;
    last = i;
  }
  ASSERT_GE(first, 0);
  auto options = Dedicated();
  options.worker_thread.cpu = last;
  options.trace_timing = true;
  Signal done;
  auto delivery =
      Delivery::Create(options, [&](const void*, size_t, const MessageInfo&) {
        cpu_set_t actual{};
        EXPECT_EQ(sched_getaffinity(0, sizeof(actual), &actual), 0);
        EXPECT_EQ(CPU_COUNT(&actual), 1);
        EXPECT_EQ(sched_getcpu(), last);
        EXPECT_EQ(Delivery::CurrentTiming().ingress_cpu, first);
        done.Notify();
      });
  ASSERT_NE(delivery, nullptr);
  std::thread submitter([&] {
    cpu_set_t mask{};
    CPU_SET(first, &mask);
    ASSERT_EQ(sched_setaffinity(0, sizeof(mask), &mask), 0);
    delivery->Submit("a", 1, MessageInfo{});
    EXPECT_EQ(sched_getcpu(), first);
  });
  submitter.join();
  EXPECT_TRUE(done.Wait());
  delivery->Stop();
  cpu_set_t after{};
  ASSERT_EQ(sched_getaffinity(0, sizeof(after), &after), 0);
  EXPECT_TRUE(CPU_EQUAL(&allowed, &after));
}
#endif

TEST(DedicatedDeliveryTest, BlockedWorkerLeavesEntirePoolAndPeerIndependent) {
  Signal blocked, pooled, release, peer_done;
  const auto caller = std::this_thread::get_id();
  const auto workers_before = Delivery::WorkerCount();
  std::thread::id worker;
  auto slow = Delivery::Create(Dedicated(),
                               [&](const void*, size_t, const MessageInfo&) {
                                 worker = std::this_thread::get_id();
                                 blocked.Notify();
                                 EXPECT_TRUE(release.Wait(1, 10s));
                               });
  ASSERT_NE(slow, nullptr);
  auto peer = Delivery::Create(Dedicated(),
                               [&](const void*, size_t, const MessageInfo&) {
                                 EXPECT_NE(std::this_thread::get_id(), caller);
                                 EXPECT_NE(std::this_thread::get_id(), worker);
                                 peer_done.Notify();
                               });
  ASSERT_NE(peer, nullptr);
  std::vector<std::shared_ptr<Delivery>> pool_users;
  ReleaseOnExit cleanup{release};
  slow->Submit(nullptr, 0, MessageInfo{});
  ASSERT_TRUE(blocked.Wait());
  EXPECT_NE(worker, caller);
  EXPECT_EQ(Delivery::WorkerCount(), workers_before);

  // Occupy every shared worker while the first dedicated callback is blocked.
  DeliveryOptions shared;
  shared.mode = DeliveryMode::kIsolated;
  do {
    auto sub =
        Delivery::Create(shared, [&](const void*, size_t, const MessageInfo&) {
          pooled.Notify();
          EXPECT_TRUE(release.Wait(1, 10s));
        });
    ASSERT_NE(sub, nullptr);
    pool_users.push_back(sub);
    sub->Submit(nullptr, 0, MessageInfo{});
  } while (pool_users.size() < Delivery::WorkerCount());
  ASSERT_GT(Delivery::WorkerCount(), 0u);
  ASSERT_TRUE(pooled.Wait(pool_users.size()));
  peer->Submit(nullptr, 0, MessageInfo{});
  EXPECT_TRUE(peer_done.Wait());
}

TEST(DedicatedDeliveryTest, FifoSurvivesEvictionAndExceptionOnSameWorker) {
  auto options = Dedicated();
  options.capacity = 3;
  options.max_bytes = 6;
  Signal entered, release, last;
  std::mutex mutex;
  std::vector<std::string> seen;
  std::thread::id worker;
  auto delivery = Delivery::Create(
      options, [&](const void* data, size_t size, const MessageInfo& info) {
        ExpectNoTiming();
        EXPECT_GT(Delivery::CurrentIngressNs(), 0);
        {
          std::lock_guard lock(mutex);
          if (seen.empty()) worker = std::this_thread::get_id();
          EXPECT_EQ(std::this_thread::get_id(), worker);
          seen.emplace_back(static_cast<const char*>(data), size);
        }
        if (info.seq_num() == 1) {
          entered.Notify();
          EXPECT_TRUE(release.Wait(1, 5s));
        } else if (info.seq_num() == 5) {
          throw 42;
        } else if (info.seq_num() == 6) {
          last.Notify();
        }
      });
  ASSERT_NE(delivery, nullptr);
  ReleaseOnExit cleanup{release};
  MessageInfo info;
  info.set_seq_num(1);
  delivery->Submit("run", 3, info);
  ASSERT_TRUE(entered.Wait());
  constexpr char tokens[] = "abcd";
  for (uint64_t seq = 2; seq <= 5; ++seq) {
    info.set_seq_num(seq);
    delivery->Submit(&tokens[seq - 2], 1, info);
  }
  const auto& stats = *options.stats;
  EXPECT_EQ(stats.overflow.load(), 1u);  // count limit evicts a
  EXPECT_EQ(stats.pending.load(), 3u);
  char bytes[] = "12345";
  info.set_seq_num(6);
  delivery->Submit(bytes, 5, info);
  bytes[0] = 'X';
  delivery->Submit("too big", 7, info);
  EXPECT_EQ(stats.oversize.load(), 1u);
  EXPECT_EQ(stats.overflow.load(), 3u);  // byte limit also evicts b and c
  EXPECT_EQ(stats.pending.load(), 2u);
  release.Notify();
  EXPECT_TRUE(last.Wait());
  delivery->Stop();
  EXPECT_EQ(seen, (std::vector<std::string>{"run", "d", "12345"}));
  EXPECT_EQ(stats.exceptions.load(), 1u);
  EXPECT_EQ(stats.delivered.load(), 2u);
  EXPECT_EQ(stats.pending.load(), 0u);
  EXPECT_EQ(stats.peak_pending.load(), 3u);
}

TEST(DedicatedDeliveryTest, RechecksSourceLifetimeAndQueueAgeAtDispatch) {
  for (const bool source_ttl : {true, false}) {
    SCOPED_TRACE(source_ttl);
    constexpr uint32_t limit_ms = 200;
    auto options = Dedicated();
    if (source_ttl) {
      options.lifespan_ms = limit_ms;
    } else {
      options.max_queue_age_ms = limit_ms;
    }
    Signal entered, release, fresh;
    std::promise<void> stale;
    auto delivery = Delivery::Create(
        options, [&](const void*, size_t, const MessageInfo& info) {
          if (info.seq_num() == 1) {
            entered.Notify();
            EXPECT_TRUE(release.Wait(1, 5s));
          } else if (info.seq_num() == 2) {
            stale.set_value();
            ADD_FAILURE() << "Expired message reached the callback";
          } else {
            fresh.Notify();
          }
        });
    ASSERT_NE(delivery, nullptr);
    ReleaseOnExit cleanup{release};
    const auto& stats = *options.stats;
    MessageInfo info;
    if (source_ttl) {
      delivery->Submit(nullptr, 0, info);
      info.set_send_time(1);
      delivery->Submit(nullptr, 0, info);
      EXPECT_EQ(stats.invalid_time.load(), 1u);
      EXPECT_EQ(stats.expired.load(), 1u);
    }
    auto submit = [&](uint64_t seq) {
      info.set_seq_num(seq);
      info.set_send_time(delivery_time::WallNowNs());
      delivery->Submit(nullptr, 0, info);
    };
    submit(1);
    ASSERT_TRUE(entered.Wait());
    submit(2);
    ASSERT_EQ(stats.pending.load(), 1u);
    // The gate establishes queue order. Only the actual TTL needs to elapse.
    EXPECT_EQ(stale.get_future().wait_for(std::chrono::milliseconds(limit_ms)),
              std::future_status::timeout);
    release.Notify();
    submit(3);
    EXPECT_TRUE(fresh.Wait());
    delivery->Stop();
    EXPECT_EQ(stats.delivered.load(), 2u);
    EXPECT_EQ(stats.expired.load(), source_ttl ? 2u : 1u);
    EXPECT_EQ(stats.pending.load(), 0u);
  }
}

TEST(DedicatedDeliveryTest, NestedInlineExceptionRestoresOuterTiming) {
  EXPECT_EQ(Delivery::CurrentIngressNs(), 0);
  ExpectNoTiming();
  DeliveryOptions inner;
  inner.stats = std::make_shared<DeliveryStats>();
  auto nested =
      Delivery::Create(inner, [](const void*, size_t, const MessageInfo&) {
        EXPECT_GT(Delivery::CurrentIngressNs(), 0);
        ExpectNoTiming();
        throw 42;
      });
  ASSERT_NE(nested, nullptr);

  auto options = Dedicated();
  options.trace_timing = true;
  Signal entered, release, done;
  DeliveryTiming before;
  auto delivery = Delivery::Create(
      options, [&](const void* data, size_t size, const MessageInfo& info) {
        if (info.seq_num() == 0) {
          entered.Notify();
          EXPECT_TRUE(release.Wait(1, 5s));
          return;
        }
        before = Delivery::CurrentTiming();
        EXPECT_GT(before.ingress_ns, 0);
        EXPECT_EQ(before.ingress_ns, Delivery::CurrentIngressNs());
        EXPECT_LE(before.ingress_ns, before.copied_ns);
        EXPECT_LE(before.copied_ns, before.enqueued_ns);
        EXPECT_LE(before.enqueued_ns, before.dequeued_ns);
        EXPECT_LE(before.dequeued_ns, delivery_time::SteadyNowNs());
        EXPECT_EQ(before.parsed_ns, 0);
        nested->Submit(data, size, info);
        const auto after = Delivery::CurrentTiming();
        EXPECT_EQ(Delivery::CurrentIngressNs(), before.ingress_ns);
        EXPECT_EQ(after.ingress_ns, before.ingress_ns);
        EXPECT_EQ(after.copied_ns, before.copied_ns);
        EXPECT_EQ(after.enqueued_ns, before.enqueued_ns);
        EXPECT_EQ(after.dequeued_ns, before.dequeued_ns);
        EXPECT_EQ(after.parsed_ns, 0);
        EXPECT_EQ(after.ingress_cpu, before.ingress_cpu);
        done.Notify();
      });
  ASSERT_NE(delivery, nullptr);
  ReleaseOnExit cleanup{release};
  MessageInfo info;
  delivery->Submit("gate", 4, info);
  ASSERT_TRUE(entered.Wait());
  info.set_seq_num(1);
  const auto start = delivery_time::SteadyNowNs();
  delivery->Submit("trace", 5, info);
  const auto queued = delivery_time::SteadyNowNs();
  release.Notify();
  EXPECT_TRUE(done.Wait());
  delivery->Stop();
  // The snapshot outlives the callback and straddles the actual queue wait.
  EXPECT_LE(start, before.ingress_ns);
  EXPECT_LE(before.enqueued_ns, queued);
  EXPECT_LE(queued, before.dequeued_ns);
  EXPECT_EQ(inner.stats->exceptions.load(), 1u);
  EXPECT_EQ(options.stats->delivered.load(), 2u);
  EXPECT_EQ(Delivery::CurrentIngressNs(), 0);
  ExpectNoTiming();
}

struct StopState {
  std::weak_ptr<Delivery> delivery;
  Signal entered, proceed, self_stopped, finish, stopping;
  std::atomic<bool> callback_done{false};
  test::WorkerExitProbe exited;
};

// No async-future destructor or join can hang the test on a broken Stop().
// Capture the result as soon as Stop returns. Delaying readiness until the
// caller exits could hide a premature return. Worker exit is checked separately.
std::future<bool> StopExternally(std::shared_ptr<Delivery> delivery,
                                 std::shared_ptr<StopState> state) {
  std::promise<bool> result;
  auto ready = result.get_future();
  std::thread([delivery, state, result = std::move(result)]() mutable {
    state->stopping.Notify();
    delivery->Stop();
    result.set_value(state->callback_done.load());
  }).detach();
  return ready;
}

void CheckConcurrentStop(bool self_first) {
  SCOPED_TRACE(self_first);
  auto options = Dedicated();
  auto state = std::make_shared<StopState>();
  auto delivery = Delivery::Create(
      options, [state](const void*, size_t, const MessageInfo&) {
        state->exited.TrackCurrent();
        state->entered.Notify();
        ASSERT_TRUE(state->proceed.Wait(1, 8s));
        auto self = state->delivery.lock();
        ASSERT_NE(self, nullptr);
        self->Stop();
        state->self_stopped.Notify();
        EXPECT_TRUE(state->finish.Wait(1, 5s));
        state->callback_done = true;
      });
  ASSERT_NE(delivery, nullptr);
  state->delivery = delivery;
  ReleaseOnExit finish{state->finish}, proceed{state->proceed};
  delivery->Submit(nullptr, 0, MessageInfo{});
  ASSERT_TRUE(state->entered.Wait());
  delivery->Submit(nullptr, 0, MessageInfo{});
  ASSERT_EQ(options.stats->pending.load(), 1u);
  if (self_first) {
    // A self-stopped worker may already be detached. External callers must
    // still wait for the active callback.
    state->proceed.Notify();
    ASSERT_TRUE(state->self_stopped.Wait());
  }
  auto first = StopExternally(delivery, state);
  auto second = StopExternally(delivery, state);
  ASSERT_TRUE(state->stopping.Wait(2));
  // In the external-first case, observe admission closing before self-stop.
  const auto deadline = std::chrono::steady_clock::now() + 2s;
  while (!options.stats->cancelled.load() &&
         std::chrono::steady_clock::now() < deadline) {
    std::this_thread::yield();
  }
  EXPECT_EQ(options.stats->cancelled.load(), 1u);
  if (!self_first) {
    state->proceed.Notify();
    ASSERT_TRUE(state->self_stopped.Wait());
  }
  EXPECT_EQ(first.wait_for(0s), std::future_status::timeout);
  EXPECT_EQ(second.wait_for(0s), std::future_status::timeout);
  state->finish.Notify();
  for (auto* result : {&first, &second}) {
    ASSERT_EQ(result->wait_for(2s), std::future_status::ready);
    EXPECT_TRUE(result->get());
  }
  EXPECT_TRUE(state->exited.Wait(2s));
  delivery->Submit(nullptr, 0, MessageInfo{});
  EXPECT_EQ(options.stats->delivered.load(), 1u);
  EXPECT_EQ(options.stats->cancelled.load(), 2u);
  EXPECT_EQ(options.stats->pending.load(), 0u);
}

TEST(DedicatedDeliveryTest, BothExternalStopsWaitThroughCallbackStop) {
  CheckConcurrentStop(false);
  CheckConcurrentStop(true);
}

TEST(DedicatedDeliveryTest, LastOwnerReleasedInCallbackExitsWithPendingWork) {
  for (const bool stop_first : {false, true}) {
    SCOPED_TRACE(stop_first);
    auto options = Dedicated();
    auto state = std::make_shared<StopState>();
    auto delivery = Delivery::Create(
        options, [state, stop_first](const void*, size_t, const MessageInfo&) {
          auto self = state->delivery.lock();
          ASSERT_NE(self, nullptr);
          state->exited.TrackCurrent();
          state->entered.Notify();
          ASSERT_TRUE(state->proceed.Wait(1, 5s));
          if (stop_first) self->Stop();
          self.reset();
          state->callback_done = true;
        });
    ASSERT_NE(delivery, nullptr);
    state->delivery = delivery;
    ReleaseOnExit cleanup{state->proceed};
    delivery->Submit(nullptr, 0, MessageInfo{});
    ASSERT_TRUE(state->entered.Wait());
    delivery->Submit(nullptr, 0, MessageInfo{});
    ASSERT_EQ(options.stats->pending.load(), 1u);
    delivery.reset();
    state->proceed.Notify();
    ASSERT_TRUE(state->exited.Wait(2s));
    EXPECT_TRUE(state->callback_done.load());
    EXPECT_TRUE(state->delivery.expired());
    EXPECT_EQ(options.stats->delivered.load(), 1u);
    EXPECT_EQ(options.stats->cancelled.load(), 1u);
    EXPECT_EQ(options.stats->pending.load(), 0u);
  }
}

#if defined(__linux__) && GTEST_HAS_DEATH_TEST
// Re-exec with a fresh pool even when other tests have started threads.
// Bound the whole child, including joins, destructors and atexit handlers.
void CheckLifecycle(void (*check)()) {
  ::testing::GTEST_FLAG(death_test_style) = "threadsafe";
  ASSERT_EXIT(
      {
        alarm(5);
        check();
        _exit(::testing::Test::HasFailure() ? 1 : 0);
      },
      ::testing::ExitedWithCode(0), "");
}

TEST(DedicatedDeliveryDeathTest, CallbackCaptureCanReenterStopOnRelease) {
  CheckLifecycle([] {
    for (auto mode : {DeliveryMode::kDedicated, DeliveryMode::kIsolated}) {
      auto options = Dedicated();
      options.mode = mode;
      bool released = false;
      std::shared_ptr<Delivery> sub;
      auto capture = std::shared_ptr<void>(nullptr, [&](void*) {
        if (sub) sub->Stop();
        released = true;
      });
      sub = Delivery::Create(
          options, [capture](const void*, size_t, const MessageInfo&) {});
      ASSERT_NE(sub, nullptr);
      capture.reset();
      sub->Stop();
      EXPECT_TRUE(released);
    }
  });
}

TEST(DedicatedDeliveryDeathTest, EveryExternalStopWaitsForWorkerTls) {
  CheckLifecycle([] {
    struct ExitGate {
      Signal& entered;
      Signal& release;
      std::atomic<bool>& finished;
      ~ExitGate() {
        entered.Notify();
        if (!release.Wait()) _exit(2);
        finished = true;
      }
    };
    for (bool self_first : {true, false}) {
      Signal invoked, in_tls, release, stopping;
      std::atomic<bool> tls_finished{false};
      std::shared_ptr<Delivery> sub;
      sub = Delivery::Create(Dedicated(),
                             [&](const void*, size_t, const MessageInfo&) {
                               thread_local ExitGate gate{in_tls, release,
                                                          tls_finished};
                               if (self_first) sub->Stop();
                               invoked.Notify();
                             });
      ASSERT_NE(sub, nullptr);
      sub->Submit(nullptr, 0, {});
      ASSERT_TRUE(invoked.Wait());
      auto stop = [&] {
        stopping.Notify();
        sub->Stop();
        return tls_finished.load();
      };
      auto first = std::async(std::launch::async, stop);
      ASSERT_TRUE(in_tls.Wait());
      auto second = std::async(std::launch::async, stop);
      ASSERT_TRUE(stopping.Wait(2));
      EXPECT_EQ(second.wait_for(20ms), std::future_status::timeout);
      EXPECT_EQ(first.wait_for(0s), std::future_status::timeout);
      release.Notify();
      EXPECT_TRUE(first.get());
      EXPECT_TRUE(second.get());
    }
  });
}

TEST(DedicatedDeliveryDeathTest, ForkChildRejectsInheritedWorker) {
  CheckLifecycle([] {
    auto options = Dedicated();
    Signal delivered;
    auto sub = Delivery::Create(
        options,
        [&](const void*, size_t, const MessageInfo&) { delivered.Notify(); });
    ASSERT_NE(sub, nullptr);
    const pid_t child = fork();
    if (child == 0) {
      alarm(2);
      sub->Submit(nullptr, 0, {});
      const bool rejected =
          options.stats->cancelled == 1 && options.stats->pending == 0;
      sub->Stop();
      sub.reset();
      _exit(rejected ? 0 : 1);
    }
    ASSERT_GT(child, 0);
    int status = 0;
    ASSERT_EQ(waitpid(child, &status, 0), child);
    ASSERT_TRUE(WIFEXITED(status));
    EXPECT_EQ(WEXITSTATUS(status), 0);
    sub->Submit(nullptr, 0, {});
    EXPECT_TRUE(delivered.Wait());
  });
}

TEST(DedicatedDeliveryDeathTest, PinnedWorkerDoesNotPinColdPool) {
  cpu_set_t allowed{};
  ASSERT_EQ(sched_getaffinity(0, sizeof(allowed), &allowed), 0);
  if (CPU_COUNT(&allowed) < 2) GTEST_SKIP() << "Need multiple CPUs";
  CheckLifecycle([] {
    ASSERT_EQ(Delivery::WorkerCount(), 0u);
    auto options = Dedicated();
    options.worker_thread.cpu = sched_getcpu();
    ASSERT_GE(options.worker_thread.cpu, 0);
    cpu_set_t original{}, actual{};
    ASSERT_EQ(sched_getaffinity(0, sizeof(original), &original), 0);
    Signal delivered;
    std::promise<std::shared_ptr<Delivery>> created;
    auto sub =
        Delivery::Create(options, [&](const void*, size_t, const MessageInfo&) {
          created.set_value(Delivery::Create(
              DeliveryOptions::ReaderDefaults(),
              [&](const void*, size_t, const MessageInfo&) {
                EXPECT_EQ(sched_getaffinity(0, sizeof(actual), &actual), 0);
                delivered.Notify();
              }));
        });
    ASSERT_NE(sub, nullptr);
    EXPECT_EQ(Delivery::WorkerCount(), 0u);
    sub->Submit(nullptr, 0, {});
    auto pooled = created.get_future().get();
    ASSERT_NE(pooled, nullptr);
    sub->Stop();
    pooled->Submit(nullptr, 0, {});
    ASSERT_TRUE(delivered.Wait());
    EXPECT_TRUE(CPU_EQUAL(&original, &actual));
  });
}

TEST(DedicatedDeliveryDeathTest, ExitStopsWorkerBeforeEarlierCleanup) {
  CheckLifecycle([] {
    static std::shared_ptr<Delivery> live;
    static std::atomic<bool> exited{false};
    struct MarkExit {
      ~MarkExit() { exited = true; }
    };
    // Observe TLS directly. Future notification may itself be torn down
    // before the delivery pool's atexit handler runs.
    ASSERT_EQ(std::atexit([] {
                if (!exited.load()) _exit(2);
              }),
              0);
    Signal invoked;
    live = Delivery::Create(Dedicated(),
                            [&](const void*, size_t, const MessageInfo&) {
                              thread_local MarkExit mark;
                              invoked.Notify();
                            });
    ASSERT_NE(live, nullptr);
    live->Submit(nullptr, 0, {});
    ASSERT_TRUE(invoked.Wait());
    std::exit(0);
  });
}

TEST(DedicatedDeliveryDeathTest, LastPublisherReleaseAfterSelfStopDoesNotJoin) {
  CheckLifecycle([] {
    auto state = std::make_shared<StopState>();
    auto publisher = Delivery::Create(
        Dedicated(), [state](const void*, size_t, const MessageInfo&) {
          state->exited.TrackCurrent();
          auto self = state->delivery.lock();
          ASSERT_NE(self, nullptr);
          self->Stop();
          self.reset();
          state->self_stopped.Notify();
          // The publisher can unblock this callback only after reset returns.
          if (!state->finish.Wait()) _exit(3);
        });
    ASSERT_NE(publisher, nullptr);
    state->delivery = publisher;
    publisher->Submit(nullptr, 0, {});
    ASSERT_TRUE(state->self_stopped.Wait());
    ASSERT_EQ(publisher.use_count(), 1);
    publisher.reset();
    EXPECT_TRUE(state->delivery.expired());
    state->finish.Notify();
    EXPECT_TRUE(state->exited.Wait(2s));
  });
}
#endif

}  // namespace
}  // namespace transport
}  // namespace cyber
}  // namespace apollo
