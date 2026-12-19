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

#include <unistd.h>

#include <chrono>
#include <cstdlib>
#include <future>
#include <memory>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "gtest/gtest.h"

#include "cyber/transport/backend/rx_thread.h"
#include "cyber/transport/backend/subscription_delivery.h"
#include "cyber/transport/backend/thread_settings.h"
#include "cyber/transport/backend/transport_backend.h"
#include "tests/worker_exit_probe.h"

namespace apollo {
namespace cyber {
namespace transport {
namespace {

class NativeRxThreadTest : public ::testing::Test {
 protected:
  void SetUp() override {
    auto* registry = TransportRegistry::Instance();
    std::string name;
    ASSERT_TRUE(registry->LoadPlugin(CYBER_ICEORYX2_PLUGIN_PATH, &name));
    backend_ = registry->GetBackend(name);
    ASSERT_NE(backend_, nullptr);
  }

  void TearDown() override {
    if (backend_) backend_->Shutdown();
    backend_.reset();
    TransportRegistry::Instance()->UnloadAllPlugins();
  }

  const std::string prefix_ = "rc2/rx_" + std::to_string(getpid()) + "/";
  TransportBackendPtr backend_;
};

TEST_F(NativeRxThreadTest, RejectSettingsWithoutPluginCapability) {
  // Local accepts arbitrary Init strings, just like an older ABI v6 plugin
  // that does not know this optional setting.
  auto local = std::make_shared<LocalTransportBackend>();
  EXPECT_TRUE(InitTransportBackend(local, ""));
  EXPECT_FALSE(InitTransportBackend(local, std::string("a\0b", 3)));
  EXPECT_FALSE(InitTransportBackend(local, "wait_ms=2; rx_thread=x,0,0"));
  EXPECT_FALSE(RxThreadApplied(local, "x", {0, 0}));
  EXPECT_FALSE(InitTransportBackend(nullptr, "rx_thread=x,0,0"));
  EXPECT_FALSE(RxThreadApplied(nullptr, "x", {0, 0}));
  local->Shutdown();
}

TEST_F(NativeRxThreadTest, RejectsMalformedAndDuplicateRules) {
  const std::vector<std::string> invalid{
      "rx_thread",
      "rx_thread=",
      "rx_thread=,0,1",
      "rx_thread=/a,0,1",
      "rx_thread=a//b,0,1",
      "rx_thread=a/,0,1",
      "rx_thread= a,0,1",
      "rx_thread=a b,0,1",
      "rx_thread=a,0",
      "rx_thread=a,,1",
      "rx_thread=a,0,",
      "rx_thread=a,0,1,2",
      "rx_thread=a,-2,1",
      "rx_thread=a,0,-1",
      "rx_thread=a,0,100",
      "rx_thread=a,0x1,1",
      "rx_thread=a,1,+1",
      "rx_thread=a,0,1x",
      "rx_thread=a, 1,1",
      "rx_thread=a,-0,1",
      "rx_thread=a,0, 1",
      "rx_thread=a,2147483648,1",
      "rx_thread=a,0,2147483648",
      "rx_thread=" + std::string(241, 'x') + ",0,1",
      "rx_thread=" + std::string("a\0b", 3) + ",0,1",
      "rx_thread=a,1,1;rx_thread=a,1,1",
      "wait_ms=5;rx_thread=a,1,1;spin_us=0;rx_thread=a,2,2",
      "rx_thread=a,1,1;rx_thread=bad,0,100"};
  for (const auto& config : invalid) {
    EXPECT_FALSE(backend_->Init(config)) << config;
  }
#ifdef __linux__
  EXPECT_FALSE(
      backend_->Init("rx_thread=a," + std::to_string(CPU_SETSIZE) + ",0"));
#endif
  ASSERT_TRUE(backend_->Init("wait_ms=5;spin_us=0"));
  EXPECT_FALSE(backend_->Init("rx_thread=a,1,1"));
}

TEST_F(NativeRxThreadTest, RepeatedOptionsRequireNativeReceiveThreads) {
  const std::string config =
      "wait_ms=5;rx_thread=ctrl/bench_cmd,5,35;spin_us=0;rx_thread=data,-1,0";
  if (!backend_->SupportsZeroCopyLoan()) {
    EXPECT_FALSE(backend_->Init(config));
    EXPECT_TRUE(backend_->Init(""));
    return;
  }
  ASSERT_TRUE(backend_->Init(config));
  EXPECT_TRUE(backend_->Init(config));
  EXPECT_FALSE(backend_->Init("rx_thread=ctrl/bench_cmd,5,34"));
}

#ifdef __linux__
TEST_F(NativeRxThreadTest, CapabilityRequiresLiveMatchingReceiveThread) {
  const std::string key = prefix_ + "confirmed";
  const ThreadSettings expected{sched_getcpu(), 0};
  ASSERT_GE(expected.cpu, 0);
  const auto config = "rx_thread=" + key + "," +
                      std::to_string(expected.cpu) + ",0";
  if (!backend_->SupportsZeroCopyLoan()) {
    EXPECT_FALSE(InitTransportBackend(backend_, config));
    return;
  }
  ASSERT_TRUE(InitTransportBackend(backend_, config));
  EXPECT_FALSE(RxThreadApplied(backend_, key, expected));
  ASSERT_TRUE(backend_->Subscribe("/" + key, [](const void*, size_t,
                                                const MessageInfo&) {}));
  EXPECT_TRUE(RxThreadApplied(backend_, key, expected));
  EXPECT_TRUE(RxThreadApplied(backend_, "/" + key, expected));
  EXPECT_FALSE(RxThreadApplied(backend_, key, {expected.cpu, 1}));
  EXPECT_FALSE(RxThreadApplied(backend_, "other", expected));
  EXPECT_FALSE(RxThreadApplied(backend_, key + '\0' + "other", expected));
  EXPECT_FALSE(RxThreadApplied(backend_, key, {-1, 0}));
  EXPECT_FALSE(InitTransportBackend(backend_, config + ";spin_us=1"));
  EXPECT_TRUE(RxThreadApplied(backend_, key, expected));
  backend_->Unsubscribe(key);
  EXPECT_FALSE(RxThreadApplied(backend_, key, expected));
}

struct Observation {
  std::thread::id worker = std::this_thread::get_id();
  cpu_set_t cpus{};
  int affinity_error =
      pthread_getaffinity_np(pthread_self(), sizeof(cpus), &cpus);
  int cpu = sched_getcpu();
  int policy = sched_getscheduler(0);
  sched_param param{};
  int sched_error = sched_getparam(0, &param);
};

// The first actual callback must already run with the requested policy.
// A second spelling of the same channel must reuse that worker.
void CheckWorker(ITransportBackend* backend, const std::string& key,
                 const cpu_set_t& cpus, int policy, int priority) {
  auto first = std::make_shared<std::promise<Observation>>();
  auto second = std::make_shared<std::promise<std::thread::id>>();
  auto result = first->get_future();
  auto other = second->get_future();
  ASSERT_TRUE(backend->Subscribe(
      "//" + key + "/", [first](const void*, size_t, const MessageInfo&) {
        first->set_value(Observation{});
      }));
  ASSERT_TRUE(backend->SubscribeWithQos(
      key, TransportQos{}, [second](const void*, size_t, const MessageInfo&) {
        second->set_value(std::this_thread::get_id());
      }));
  ASSERT_TRUE(backend->Publish("/" + key, "x", 1, MessageInfo{}));
  ASSERT_EQ(result.wait_for(std::chrono::seconds(2)),
            std::future_status::ready);
  ASSERT_EQ(other.wait_for(std::chrono::seconds(2)), std::future_status::ready);
  const auto actual = result.get();
  EXPECT_NE(actual.worker, std::this_thread::get_id());
  EXPECT_EQ(actual.worker, other.get());
  EXPECT_EQ(actual.affinity_error, 0);
  EXPECT_TRUE(CPU_EQUAL(&actual.cpus, &cpus));
  ASSERT_GE(actual.cpu, 0);
  EXPECT_TRUE(CPU_ISSET(actual.cpu, &cpus));
  EXPECT_EQ(actual.sched_error, 0);
  EXPECT_EQ(actual.policy, policy);
  EXPECT_EQ(actual.param.sched_priority, priority);
  backend->Unsubscribe(key);
}

TEST_F(NativeRxThreadTest, OnlyExactKeysChangeAndShutdownClearsRules) {
  if (!backend_->SupportsZeroCopyLoan()) GTEST_SKIP();
  const Observation caller;
  ASSERT_EQ(caller.affinity_error, 0);
  ASSERT_EQ(caller.sched_error, 0);
  ASSERT_GE(caller.cpu, 0);
  ASSERT_LT(caller.cpu, CPU_SETSIZE);
  const std::string key = prefix_ + "ctrl";
  const std::string next = prefix_ + "data";
  int next_cpu = caller.cpu;
  for (int i = 0; i < CPU_SETSIZE; ++i) {
    if (i != caller.cpu && CPU_ISSET(i, &caller.cpus)) {
      next_cpu = i;
      break;
    }
  }
  ASSERT_TRUE(backend_->Init("rx_thread=" + key + "," +
                             std::to_string(caller.cpu) +
                             ",0;wait_ms=5;rx_thread=" + next + "," +
                             std::to_string(next_cpu) + ",0"));
  cpu_set_t pinned{};
  CPU_SET(caller.cpu, &pinned);
  cpu_set_t next_pinned{};
  CPU_SET(next_cpu, &next_pinned);
  CheckWorker(backend_.get(), key, pinned, caller.policy,
              caller.param.sched_priority);
  CheckWorker(backend_.get(), key + "/child", caller.cpus, caller.policy,
              caller.param.sched_priority);
  CheckWorker(backend_.get(), next, next_pinned, caller.policy,
              caller.param.sched_priority);
  const Observation after;
  EXPECT_TRUE(CPU_EQUAL(&after.cpus, &caller.cpus));
  backend_->Shutdown();
  ASSERT_TRUE(backend_->Init(""));
  CheckWorker(backend_.get(), key, caller.cpus, caller.policy,
              caller.param.sched_priority);
}

TEST_F(NativeRxThreadTest, FifoIsVerifiedOrSubscriptionFailsSynchronously) {
  if (!backend_->SupportsZeroCopyLoan()) GTEST_SKIP();
  int permission = 0;
  std::thread([&] {
    sched_param param{};
    param.sched_priority = 1;
    permission = pthread_setschedparam(pthread_self(), SCHED_FIFO, &param);
  }).join();
  const std::string key = prefix_ + "fifo";
  ASSERT_TRUE(backend_->Init("rx_thread=" + key + ",-1,1"));
  if (permission == 0) {
    const Observation caller;
    CheckWorker(backend_.get(), key, caller.cpus, SCHED_FIFO, 1);
  } else {
    EXPECT_FALSE(
        backend_->Subscribe(key, [](const void*, size_t, const MessageInfo&) {
          ADD_FAILURE() << "callback after failed scheduling";
        }));
  }
}

TEST_F(NativeRxThreadTest, FailedStartupReleasesCallbacksAndDoesNotBindPrefix) {
  if (!backend_->SupportsZeroCopyLoan()) GTEST_SKIP();
  constexpr int cpu = CPU_SETSIZE - 1;
  int probe = 0;
  std::thread([&] {
    cpu_set_t cpus{};
    CPU_SET(cpu, &cpus);
    probe = pthread_setaffinity_np(pthread_self(), sizeof(cpus), &cpus);
  }).join();
  if (probe == 0) GTEST_SKIP() << "Highest representable CPU is available";
  const std::string key = prefix_ + "bad";
  ASSERT_TRUE(backend_->Init("max_subs=1;rx_thread=" + key + "," +
                             std::to_string(cpu) + ",0"));
  for (bool with_qos : {true, false, true}) {
    auto owner = std::make_shared<int>();
    std::weak_ptr<int> weak = owner;
    RawMessageCallback callback = [owner](const void*, size_t,
                                          const MessageInfo&) {
      ADD_FAILURE() << "callback after failed affinity";
    };
    owner.reset();
    if (with_qos) {
      EXPECT_FALSE(backend_->SubscribeWithQos("/" + key, TransportQos{},
                                              std::move(callback)));
    } else {
      EXPECT_FALSE(backend_->Subscribe(key, std::move(callback)));
    }
    callback = nullptr;
    EXPECT_TRUE(weak.expired());
  }
  const Observation caller;
  CheckWorker(backend_.get(), key + "2", caller.cpus, caller.policy,
              caller.param.sched_priority);
  backend_->Shutdown();
  ASSERT_TRUE(backend_->Init(""));
  CheckWorker(backend_.get(), key, caller.cpus, caller.policy,
              caller.param.sched_priority);
}

#if GTEST_HAS_DEATH_TEST
class NativeRxThreadDeathTest : public NativeRxThreadTest {
 protected:
  // Re-exec for a cold pool and private environment. Bound even a stuck join
  // or a thread that never finishes tearing down its callback captures.
  template <class Check>
  void RunChild(Check check, bool pin_rx = true) {
    if (!backend_->SupportsZeroCopyLoan()) GTEST_SKIP();
    ASSERT_EQ(origin_.affinity_error, 0);
    ASSERT_EQ(origin_.sched_error, 0);
    ASSERT_GE(origin_.cpu, 0);
    ::testing::GTEST_FLAG(death_test_style) = "threadsafe";
    ASSERT_EXIT(
        {
          alarm(8);
          unsetenv("CYBER_SECURITY_POLICY");
          unsetenv("CYBER_SECURITY_ENFORCE");
          unsetenv("CYBER_SECURITY_ROLE");
          if (!InitTransportBackend(backend_, pin_rx ? config_ : "")) _exit(2);
          check();
          TearDown();
          _exit(::testing::Test::HasFailure() ? 1 : 0);
        },
        ::testing::ExitedWithCode(0), "");
  }

  int OtherCpu() const {
    for (int i = 0; i < CPU_SETSIZE; ++i) {
      if (i != origin_.cpu && CPU_ISSET(i, &origin_.cpus)) return i;
    }
    return -1;
  }

  bool Reload(HybridTransportRouter& router, const std::string& config) {
    const auto spec = std::string(CYBER_ICEORYX2_PLUGIN_PATH) + "::" + config;
    EXPECT_EQ(setenv("CYBER_TRANSPORT_PLUGINS", spec.c_str(), 1), 0);
    return router.LoadFromEnv();
  }

  void CheckColdPool(bool pin_rx);

  const Observation origin_{};
  const ThreadSettings rx_{origin_.cpu, 0};
  const std::string key_ = prefix_ + "child";
  const std::string config_ =
      "wait_ms=1;rx_thread=" + key_ + "," + std::to_string(rx_.cpu) + ",0";
};

TEST_F(NativeRxThreadDeathTest, LastBackendReleasedOnReceiveThread) {
  RunChild([&] {
    std::weak_ptr<ITransportBackend> weak = backend_;
    std::promise<void> released;
    auto exited = std::make_shared<test::WorkerExitProbe>();
    ASSERT_TRUE(backend_->Subscribe(
        key_, [this, weak, gate = released.get_future().share(), exited](
                  const void*, size_t, const MessageInfo&) {
          gate.wait();
          if (auto self = weak.lock()) self->Unsubscribe(key_);
          TransportRegistry::Instance()->UnloadAllPlugins();
          exited->TrackCurrent();
        }));
    ASSERT_TRUE(backend_->Publish(key_, "x", 1, {}));
    backend_.reset();
    EXPECT_FALSE(weak.expired());
    released.set_value();
    ASSERT_TRUE(exited->Wait(std::chrono::seconds(4)));
    EXPECT_TRUE(weak.expired());
  });
}

TEST_F(NativeRxThreadDeathTest, ReloadFromCallbackDuringShutdown) {
  RunChild([&] {
    HybridTransportRouter router;
    ASSERT_TRUE(Reload(router, config_));
    std::promise<void> entered;
    ASSERT_TRUE(
        backend_->Subscribe(key_, [&](const void*, size_t, const MessageInfo&) {
          entered.set_value();
          // Shutdown removes the subscription before joining this callback.
          while (RxThreadApplied(backend_, key_, rx_)) {
            std::this_thread::yield();
          }
          EXPECT_FALSE(router.LoadFromEnv());
        }));
    ASSERT_TRUE(RxThreadApplied(backend_, key_, rx_));
    ASSERT_TRUE(backend_->Publish(key_, "x", 1, {}));
    entered.get_future().get();
    backend_->Shutdown();
  });
}

TEST_F(NativeRxThreadDeathTest, ReloadRejectsRuleRemovalAndChange) {
  RunChild([&] {
    HybridTransportRouter router;
    ASSERT_TRUE(Reload(router, config_));
    const auto noop = [](const void*, size_t, const MessageInfo&) {};
    ASSERT_TRUE(backend_->Subscribe(key_, noop));
    EXPECT_FALSE(Reload(router, "wait_ms=1"));
    EXPECT_FALSE(Reload(router, ""));
    EXPECT_FALSE(Reload(router, "wait_ms=1;rx_thread=" + key_ + ",-1,0"));
    EXPECT_EQ(TransportRegistry::Instance()->GetBackend(backend_->Name()),
              backend_);
    EXPECT_TRUE(RxThreadApplied(backend_, key_, rx_));
    EXPECT_TRUE(Reload(router, config_));
    backend_->Unsubscribe(key_);
    ASSERT_TRUE(backend_->Subscribe(key_, noop));
    EXPECT_TRUE(RxThreadApplied(backend_, key_, rx_));
  });
}

TEST_F(NativeRxThreadDeathTest, QueryDetectsAffinityChangedByCallback) {
  const int other = OtherCpu();
  if (other < 0) GTEST_SKIP() << "Need multiple CPUs";
  RunChild([&] {
    std::promise<int> moved;
    ASSERT_TRUE(
        backend_->Subscribe(key_, [&](const void*, size_t, const MessageInfo&) {
          moved.set_value(ThreadSettings{other, 0}.ApplyToCurrent());
        }));
    ASSERT_TRUE(RxThreadApplied(backend_, key_, rx_));
    ASSERT_TRUE(backend_->Publish(key_, "x", 1, {}));
    EXPECT_EQ(moved.get_future().get(), 0);
    EXPECT_FALSE(RxThreadApplied(backend_, key_, rx_));
    backend_->Unsubscribe(key_);
  });
}

void NativeRxThreadDeathTest::CheckColdPool(bool pin_rx) {
  const int other = OtherCpu();
  if (other < 0) GTEST_SKIP() << "Need multiple CPUs";
  auto check = [&] {
    using Delivery = SubscriptionDelivery;
    std::promise<bool> subscribed;
    std::promise<std::shared_ptr<Delivery>> created;
    std::promise<Observation> actual;
    auto observe = [&](const void*, size_t, const MessageInfo&) {
      actual.set_value(Observation{});
    };
    auto start_pool = [&](const void*, size_t, const MessageInfo&) {
      created.set_value(
          Delivery::Create(DeliveryOptions::ReaderDefaults(), observe));
    };
    DeliveryOptions options;
    options.mode = DeliveryMode::kDedicated;
    options.worker_thread.cpu = other;
    // Exercise FIFO inheritance when permitted, without retuning the caller.
    std::thread([&] {
      if (ThreadSettings{-1, 1}.ApplyToCurrent() == 0) {
        options.worker_thread.fifo_priority = 1;
      }
    }).join();
    auto parent =
        Delivery::Create(options, [&](const void*, size_t, const MessageInfo&) {
          EXPECT_EQ(sched_getcpu(), other);
          subscribed.set_value(backend_->Subscribe(key_, start_pool));
        });
    ASSERT_NE(parent, nullptr);
    parent->Submit(nullptr, 0, {});
    ASSERT_TRUE(subscribed.get_future().get());
    parent->Stop();
    EXPECT_EQ(RxThreadApplied(backend_, key_, rx_), pin_rx);
    ASSERT_EQ(Delivery::WorkerCount(), 0u);
    ASSERT_TRUE(backend_->Publish(key_, "x", 1, {}));
    auto pooled = created.get_future().get();
    backend_->Unsubscribe(key_);
    ASSERT_NE(pooled, nullptr);
    ASSERT_GT(Delivery::WorkerCount(), 0u);
    pooled->Submit(nullptr, 0, {});
    const auto observed = actual.get_future().get();
    pooled->Stop();
    ASSERT_EQ(observed.affinity_error, 0);
    ASSERT_EQ(observed.sched_error, 0);
    EXPECT_TRUE(CPU_EQUAL(&observed.cpus, &origin_.cpus));
    EXPECT_EQ(observed.policy, origin_.policy);
    EXPECT_EQ(observed.param.sched_priority, origin_.param.sched_priority);
  };
  RunChild(check, pin_rx);
}

TEST_F(NativeRxThreadDeathTest, DedicatedViaPinnedRxPreservesColdPool) {
  CheckColdPool(true);
}

TEST_F(NativeRxThreadDeathTest, DedicatedViaInheritedRxPreservesColdPool) {
  CheckColdPool(false);
}
#endif  // GTEST_HAS_DEATH_TEST
#endif  // __linux__

}  // namespace
}  // namespace transport
}  // namespace cyber
}  // namespace apollo
