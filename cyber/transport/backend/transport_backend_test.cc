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

#include <atomic>
#include <cstring>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>

#include "gtest/gtest.h"

#include "cyber/transport/backend/transport_backend.h"

namespace apollo {
namespace cyber {
namespace transport {

namespace {

class FakeShutdownBackend : public LocalTransportBackend {
 public:
  FakeShutdownBackend(std::string name, std::atomic<int>* shutdown_count,
                      bool should_throw)
      : name_(std::move(name)),
        shutdown_count_(shutdown_count),
        should_throw_(should_throw) {}

  std::string Name() const override { return name_; }
  void Shutdown() override {
    shutdown_count_->fetch_add(1, std::memory_order_relaxed);
    if (should_throw_) {
      throw std::runtime_error("intentional shutdown failure");
    }
  }

 private:
  std::string name_;
  std::atomic<int>* shutdown_count_;
  bool should_throw_;
};

}  // namespace

struct TransportRegistryTestAccess {
  static void MarkPlugin(TransportRegistry* registry, const std::string& name) {
    std::lock_guard<std::mutex> lk(registry->mtx_);
    auto it = registry->backends_.find(name);
    ASSERT_NE(it, registry->backends_.end());
    it->second.is_plugin = true;
  }
};

TEST(TransportBackendTest, LocalBackendPubSubAndRegistry) {
  auto* reg = TransportRegistry::Instance();
  ASSERT_NE(reg, nullptr);

  auto local = reg->GetBackend("local");
  ASSERT_NE(local, nullptr);
  EXPECT_EQ(local->Name(), "local");

  std::string received;
  uint64_t received_seq = 0;
  ASSERT_TRUE(local->Subscribe(
      "/v11/test", [&](const void* data, size_t size, const MessageInfo& info) {
        received.assign(static_cast<const char*>(data), size);
        received_seq = info.seq_num();
      }));

  const std::string payload = "hello_v11_transport";
  MessageInfo info;
  info.set_seq_num(42);
  ASSERT_TRUE(local->Publish("/v11/test", payload.data(), payload.size(), info));
  EXPECT_EQ(received, payload);
  EXPECT_EQ(received_seq, 42U);

  local->Unsubscribe("/v11/test");
  received.clear();
  ASSERT_TRUE(local->Publish("/v11/test", payload.data(), payload.size(), info));
  EXPECT_TRUE(received.empty());
}

TEST(TransportBackendTest, LoadNonExistentPluginFailsCleanly) {
  auto* reg = TransportRegistry::Instance();
  EXPECT_FALSE(reg->LoadPlugin("/nonexistent/libfake_transport.so"));
}

TEST(TransportBackendTest, ExitUnloadIsolatesThrowingShutdown) {
  auto* reg = TransportRegistry::Instance();
  std::atomic<int> throwing_shutdowns{0};
  std::atomic<int> good_shutdowns{0};
  auto throwing = std::make_shared<FakeShutdownBackend>(
      "test_throwing_plugin", &throwing_shutdowns, true);
  auto good = std::make_shared<FakeShutdownBackend>(
      "test_good_plugin", &good_shutdowns, false);
  std::weak_ptr<ITransportBackend> throwing_weak = throwing;
  std::weak_ptr<ITransportBackend> good_weak = good;
  ASSERT_TRUE(reg->RegisterBackend(throwing));
  ASSERT_TRUE(reg->RegisterBackend(good));
  TransportRegistryTestAccess::MarkPlugin(reg, throwing->Name());
  TransportRegistryTestAccess::MarkPlugin(reg, good->Name());

  EXPECT_NO_FATAL_FAILURE(reg->UnloadPluginsAtExit());

  EXPECT_EQ(throwing_shutdowns.load(), 1);
  EXPECT_EQ(good_shutdowns.load(), 1);
  EXPECT_EQ(reg->GetBackend(throwing->Name()), nullptr);
  EXPECT_EQ(reg->GetBackend(good->Name()), nullptr);
  EXPECT_NE(reg->GetBackend("local"), nullptr);
  throwing.reset();
  good.reset();
  EXPECT_TRUE(throwing_weak.expired());
  EXPECT_TRUE(good_weak.expired());
}

TEST(TransportBackendTest, ExplicitUnloadRunsAllShutdownsBeforeRethrow) {
  auto* reg = TransportRegistry::Instance();
  std::atomic<int> throwing_shutdowns{0};
  std::atomic<int> good_shutdowns{0};
  auto throwing = std::make_shared<FakeShutdownBackend>(
      "test_explicit_throwing_plugin", &throwing_shutdowns, true);
  auto good = std::make_shared<FakeShutdownBackend>(
      "test_explicit_good_plugin", &good_shutdowns, false);
  ASSERT_TRUE(reg->RegisterBackend(throwing));
  ASSERT_TRUE(reg->RegisterBackend(good));
  TransportRegistryTestAccess::MarkPlugin(reg, throwing->Name());
  TransportRegistryTestAccess::MarkPlugin(reg, good->Name());

  EXPECT_THROW(reg->UnloadAllPlugins(), std::runtime_error);

  EXPECT_EQ(throwing_shutdowns.load(), 1);
  EXPECT_EQ(good_shutdowns.load(), 1);
  EXPECT_EQ(reg->GetBackend(throwing->Name()), nullptr);
  EXPECT_EQ(reg->GetBackend(good->Name()), nullptr);
}

}  // namespace transport
}  // namespace cyber
}  // namespace apollo
