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

TEST(TransportBackendTest, PublisherHandleFastPathAndFallback) {
  auto* reg = TransportRegistry::Instance();
  auto* router = HybridTransportRouter::Global();
  ASSERT_NE(reg, nullptr);
  ASSERT_NE(router, nullptr);

  auto local = reg->GetBackend("local");
  ASSERT_NE(local, nullptr);

  // LocalTransportBackend does not override CreatePublisherHandle (returns
  // nullptr); router must gracefully fall back to backend->Publish.
  EXPECT_EQ(router->CreatePublisherHandle(local, "/v11/handle_fallback"),
            nullptr);

  std::string received;
  uint64_t received_seq = 0;
  ASSERT_TRUE(local->Subscribe(
      "/v11/handle_fallback",
      [&](const void* data, size_t size, const MessageInfo& info) {
        received.assign(static_cast<const char*>(data), size);
        received_seq = info.seq_num();
      }));

  const std::string payload = "fallback_payload";
  MessageInfo info;
  info.set_seq_num(99);
  ASSERT_TRUE(router->PublishWithHandle(local, nullptr, "/v11/handle_fallback",
                                        payload.data(), payload.size(), info));
  EXPECT_EQ(received, payload);
  EXPECT_EQ(received_seq, 99U);

  // Verify PublishLoanedWithHandle fallback path as well.
  auto loaned = local->Loan("/v11/handle_fallback", payload.size());
  ASSERT_TRUE(loaned.valid());
  std::memcpy(loaned.data(), payload.data(), payload.size());
  info.set_seq_num(100);
  received.clear();
  ASSERT_TRUE(router->PublishLoanedWithHandle(
      local, nullptr, "/v11/handle_fallback", std::move(loaned), info));
  EXPECT_EQ(received, payload);
  EXPECT_EQ(received_seq, 100U);

  local->Unsubscribe("/v11/handle_fallback");
}

namespace {

class CountingHandleBackend : public LocalTransportBackend {
 public:
  explicit CountingHandleBackend(std::string name) : name_(std::move(name)) {}
  std::string Name() const override { return name_; }

  bool Publish(const std::string& channel, const void* data, size_t size,
               const MessageInfo& info) override {
    backend_publishes_.fetch_add(1, std::memory_order_relaxed);
    return LocalTransportBackend::Publish(channel, data, size, info);
  }

  PublisherHandlePtr CreatePublisherHandle(
      const std::string& channel) override {
    class Handle final : public IPublisherHandle {
     public:
      Handle(CountingHandleBackend* owner, std::string ch)
          : owner_(owner), ch_(std::move(ch)) {}
      uint64_t backend_id() const noexcept override {
        return owner_->backend_id();
      }
      const std::string& channel() const noexcept override { return ch_; }
      bool SupportsZeroCopyLoan() const noexcept override { return false; }
      LoanedBuffer Loan(size_t size) override {
        return owner_->ITransportBackend::Loan(ch_, size);
      }
      bool Publish(const void* data, size_t size,
                   const MessageInfo& info) override {
        owner_->handle_publishes_.fetch_add(1, std::memory_order_relaxed);
        return owner_->LocalTransportBackend::Publish(ch_, data, size, info);
      }
      bool PublishLoaned(LoanedBuffer&& buffer,
                         const MessageInfo& info) override {
        owner_->handle_publishes_.fetch_add(1, std::memory_order_relaxed);
        const bool ok = owner_->LocalTransportBackend::Publish(
            ch_, buffer.data(), buffer.size(), info);
        buffer.reset();
        return ok;
      }

     private:
      CountingHandleBackend* owner_;
      std::string ch_;
    };
    return std::make_shared<Handle>(this, channel);
  }

  int handle_publishes() const { return handle_publishes_.load(); }
  int backend_publishes() const { return backend_publishes_.load(); }

 private:
  std::string name_;
  std::atomic<int> handle_publishes_{0};
  std::atomic<int> backend_publishes_{0};
};

}  // namespace

TEST(TransportBackendTest, PublisherHandleV6FastPathAndAbiGate) {
  auto* reg = TransportRegistry::Instance();
  auto* router = HybridTransportRouter::Global();
  ASSERT_NE(reg, nullptr);
  ASSERT_NE(router, nullptr);

  auto v6_backend =
      std::make_shared<CountingHandleBackend>("test_v6_handle_backend");
  auto v5_backend =
      std::make_shared<CountingHandleBackend>("test_v5_handle_backend");
  ASSERT_TRUE(v6_backend->Init({}));
  ASSERT_TRUE(v5_backend->Init({}));
  ASSERT_TRUE(reg->RegisterBackendWithAbi(v6_backend, 6));
  ASSERT_TRUE(reg->RegisterBackendWithAbi(v5_backend, 5));

  // ABI v5 backend must not have CreatePublisherHandle invoked.
  EXPECT_EQ(router->CreatePublisherHandle(v5_backend, "/v11/v5_gate"), nullptr);

  // ABI v6 backend returns bound handle and uses fast path.
  auto handle = router->CreatePublisherHandle(v6_backend, "/v11/v6_fast");
  ASSERT_NE(handle, nullptr);

  std::string received;
  ASSERT_TRUE(v6_backend->Subscribe(
      "/v11/v6_fast",
      [&](const void* data, size_t size, const MessageInfo&) {
        received.assign(static_cast<const char*>(data), size);
      }));

  const std::string payload = "fast_path_ok";
  MessageInfo info;
  info.set_seq_num(7);
  ASSERT_TRUE(router->PublishWithHandle(v6_backend, handle, "/v11/v6_fast",
                                        payload.data(), payload.size(), info));
  EXPECT_EQ(received, payload);
  EXPECT_EQ(v6_backend->handle_publishes(), 1);
  EXPECT_EQ(v6_backend->backend_publishes(), 0);

  // Mismatched backend_id falls back cleanly to backend->Publish.
  ASSERT_TRUE(router->PublishWithHandle(v5_backend, handle, "/v11/v6_fast",
                                        payload.data(), payload.size(), info));
  EXPECT_EQ(v5_backend->backend_publishes(), 1);
  EXPECT_EQ(v6_backend->handle_publishes(), 1);

  v6_backend->Unsubscribe("/v11/v6_fast");
  reg->UnregisterBackend("test_v6_handle_backend");
  reg->UnregisterBackend("test_v5_handle_backend");
}

}  // namespace transport
}  // namespace cyber
}  // namespace apollo
