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

#ifndef CYBER_NODE_DYNAMIC_CHANNEL_H_
#define CYBER_NODE_DYNAMIC_CHANNEL_H_

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <utility>

#include "cyber/message/dynamic_pod.h"
#include "cyber/time/time.h"
#include "cyber/transport/backend/subscription_delivery.h"
#include "cyber/transport/backend/transport_backend.h"
#include "cyber/transport/message/message_info.h"

namespace apollo {
namespace cyber {

namespace dynamic_channel_detail {

// Exact canonical channel validation shared by writers, readers, and Node
// auto-resolution. Rejects alternate slash spellings ("//a", "/a/", "a"),
// wildcards, and whitespace/control characters instead of normalizing them.
inline bool IsCanonicalChannel(const std::string& channel) noexcept {
  if (channel.size() < 2 || channel.front() != '/' ||
      channel.back() == '/') {
    return false;
  }
  bool prev_slash = false;
  for (const unsigned char c : channel) {
    if (c <= 0x20 || c == 0x7f || c == '*' || c == '?' || c == '$' ||
        c == '#') {
      return false;
    }
    if (c == '/') {
      if (prev_slash) {
        return false;
      }
      prev_slash = true;
    } else {
      prev_slash = false;
    }
  }
  return true;
}

// Backend kind filter checked once at construction so Name() (which returns a
// std::string) is never called per frame. Local shims are unsupported and
// routed Zenoh (including SHM loans) is never a raw POD channel.
inline bool IsTrustedBackendKind(
    const transport::TransportBackendPtr& backend) noexcept {
  if (!backend) {
    return false;
  }
  try {
    std::string name = backend->Name();
    if (name.empty()) {
      return false;
    }
    for (char& c : name) {
      if (c >= 'A' && c <= 'Z') {
        c = static_cast<char>(c - 'A' + 'a');
      }
    }
    if (name == "local" || name.find("zenoh") != std::string::npos) {
      return false;
    }
    return true;
  } catch (...) {
    return false;
  }
}

inline bool SupportsZeroCopy(
    const transport::TransportBackendPtr& backend) noexcept {
  if (!backend) {
    return false;
  }
  try {
    return backend->SupportsZeroCopyLoan();
  } catch (...) {
    return false;
  }
}

inline bool IsUsableZeroCopyBackend(
    const transport::TransportBackendPtr& backend) noexcept {
  return IsTrustedBackendKind(backend) && SupportsZeroCopy(backend);
}

}  // namespace dynamic_channel_detail

// Resolves a backend for Node::CreateDynamicWriter/Reader auto-selection.
// Only a registered native iceoryx2 backend that advertises zero-copy loans
// is accepted. Routed backends (including Zenoh SHM) and local shims are never
// selected for raw POD channels.
inline transport::TransportBackendPtr ResolveDynamicChannelBackend(
    const std::string& channel) {
  if (!dynamic_channel_detail::IsCanonicalChannel(channel)) {
    return nullptr;
  }
  auto* registry = transport::TransportRegistry::Instance();
  if (registry == nullptr) {
    return nullptr;
  }
  auto backend = registry->GetBackend("iceoryx2");
  if (!dynamic_channel_detail::IsUsableZeroCopyBackend(backend)) {
    return nullptr;
  }
  return backend;
}

// Header-only zero-copy writer for generated dynamic POD types (D).
//
// The explicit constructor accepts a trusted zero-copy backend and canonical
// channel; Zenoh/local and invalid channels fail valid(). Loans are exclusively
// zero-copy: Loan() fails closed if the backend does not advertise zero-copy
// loans or returns a fallback (copied) buffer. A loan's view() is valid only
// until WriteLoaned(std::move(loan)) or the loan's destruction; moved-from and
// default-constructed loans are invalid, their bool/size/is_zero_copy queries
// are safe, and WriteLoaned returns false without aborting.
template <typename D>
class DynamicWriter {
 private:
  struct State {
    State(transport::TransportBackendPtr b, std::string c)
        : backend(std::move(b)),
          channel(std::move(c)),
          trusted_backend(dynamic_channel_detail::IsTrustedBackendKind(backend)),
          sender_id(true),
          spare_id(false) {
      if (backend != nullptr && trusted_backend &&
          dynamic_channel_detail::IsCanonicalChannel(channel)) {
        if (auto* router = transport::HybridTransportRouter::Global()) {
          pub_handle = router->CreatePublisherHandle(backend, channel);
        }
      }
    }

    transport::TransportBackendPtr backend;
    transport::PublisherHandlePtr pub_handle;
    std::string channel;
    bool trusted_backend = false;
    transport::Identity sender_id;
    transport::Identity spare_id;
    std::atomic<uint64_t> seq{1};
  };

 public:
  using Sizes = typename D::Sizes;
  using MutableView = typename D::MutableView;

  class LoanHandle {
   public:
    LoanHandle() noexcept = default;
    LoanHandle(const LoanHandle&) = delete;
    LoanHandle& operator=(const LoanHandle&) = delete;

    LoanHandle(LoanHandle&& other) noexcept { MoveFrom(std::move(other)); }

    LoanHandle& operator=(LoanHandle&& other) noexcept {
      if (this != &other) {
        Reset();
        MoveFrom(std::move(other));
      }
      return *this;
    }

    ~LoanHandle() = default;

    bool valid() const noexcept {
      return view_.has_value() && buffer_.valid() &&
             buffer_.is_zero_copy() && buffer_.data() != nullptr &&
             buffer_.size() > 0 && buffer_.size() == expected_size_;
    }

    explicit operator bool() const noexcept { return valid(); }

    // True only for a valid zero-copy loan; false for invalid/moved-from loans.
    bool is_zero_copy() const noexcept { return valid(); }

    size_t size() const noexcept { return valid() ? expected_size_ : 0; }

    // The mutable view is valid only while this loan is valid and before it is
    // published. Calling view() on an invalid or moved-from loan aborts.
    MutableView& view() & {
      if (!view_.has_value()) {
        std::abort();
      }
      return *view_;
    }

    const MutableView& view() const& {
      if (!view_.has_value()) {
        std::abort();
      }
      return *view_;
    }

    MutableView* operator->() {
      if (!view_.has_value()) {
        std::abort();
      }
      return &(*view_);
    }

    const MutableView* operator->() const {
      if (!view_.has_value()) {
        std::abort();
      }
      return &(*view_);
    }

   private:
    template <typename T>
    friend class DynamicWriter;

    void MoveFrom(LoanHandle&& other) noexcept {
      issuer_ = std::move(other.issuer_);
      buffer_ = std::move(other.buffer_);
      view_ = std::move(other.view_);
      expected_size_ = other.expected_size_;
      other.view_.reset();
      other.expected_size_ = 0;
    }

    void Reset() noexcept {
      view_.reset();
      buffer_.reset();
      issuer_.reset();
      expected_size_ = 0;
    }

    std::shared_ptr<State> issuer_;
    transport::LoanedBuffer buffer_;
    std::optional<MutableView> view_;
    size_t expected_size_ = 0;
  };

  DynamicWriter() noexcept = default;

  DynamicWriter(transport::TransportBackendPtr local, std::string channel)
      : state_(std::make_shared<State>(std::move(local), std::move(channel))) {}

  DynamicWriter(const DynamicWriter&) = delete;
  DynamicWriter& operator=(const DynamicWriter&) = delete;
  DynamicWriter(DynamicWriter&&) noexcept = default;
  DynamicWriter& operator=(DynamicWriter&&) noexcept = default;
  ~DynamicWriter() = default;

  bool valid() const noexcept {
    return state_ != nullptr && state_->backend != nullptr &&
           state_->trusted_backend &&
           dynamic_channel_detail::IsCanonicalChannel(state_->channel);
  }

  const std::string& channel() const noexcept {
    static const std::string kEmpty;
    return state_ != nullptr ? state_->channel : kEmpty;
  }

  LoanHandle Loan(const Sizes& sizes) {
    const bool zc_ok =
        valid() &&
        (state_->pub_handle != nullptr
             ? state_->pub_handle->SupportsZeroCopyLoan()
             : dynamic_channel_detail::SupportsZeroCopy(state_->backend));
    if (!zc_ok) {
      return LoanHandle{};
    }
    try {
      auto* router = transport::HybridTransportRouter::Global();
      if (router == nullptr ||
          !router->Authorize(transport::security::ResourceType::kTopic,
                             transport::security::AccessAction::kPublish,
                             state_->channel)) {
        return LoanHandle{};
      }
      const size_t bytes = D::ByteSize(sizes);
      if (bytes == 0 || bytes > message::dynamic_pod::kMaxFrameBytes) {
        return LoanHandle{};
      }

      transport::LoanedBuffer buffer =
          state_->pub_handle ? state_->pub_handle->Loan(bytes)
                             : state_->backend->Loan(state_->channel, bytes);
      if (!buffer.valid() || !buffer.is_zero_copy() ||
          buffer.data() == nullptr || buffer.size() != bytes ||
          buffer.capacity() < bytes ||
          buffer.backend_id() != state_->backend->backend_id() ||
          buffer.channel_key().empty()) {
        return LoanHandle{};
      }

      auto view = D::Init(buffer.data(), buffer.size(), sizes);
      if (!view.has_value()) {
        return LoanHandle{};
      }

      LoanHandle loan;
      loan.issuer_ = state_;
      loan.buffer_ = std::move(buffer);
      loan.expected_size_ = bytes;
      loan.view_.emplace(std::move(*view));
      return loan;
    } catch (...) {
      return LoanHandle{};
    }
  }

  bool WriteLoaned(LoanHandle&& loan) {
    if (!valid()) {
      LoanHandle release(std::move(loan));
      return false;
    }
    return WriteLoaned(std::move(loan), MakeMessageInfo());
  }

  bool WriteLoaned(LoanHandle&& loan, const transport::MessageInfo& info) {
    LoanHandle owned(std::move(loan));
    const bool zc_ok =
        valid() && owned.valid() &&
        owned.issuer_.get() == state_.get() &&
        (state_->pub_handle != nullptr
             ? state_->pub_handle->SupportsZeroCopyLoan()
             : dynamic_channel_detail::SupportsZeroCopy(state_->backend));
    if (!zc_ok) {
      return false;
    }
    auto& buffer = owned.buffer_;
    if (buffer.backend_id() != state_->backend->backend_id() ||
        buffer.channel_key().empty()) {
      return false;
    }
    try {
      if (!D::Open(buffer.data(), buffer.size()).has_value()) {
        return false;
      }
    } catch (...) {
      return false;
    }
    owned.view_.reset();
    transport::LoanedBuffer borrowed = std::move(buffer);
    try {
      auto* router = transport::HybridTransportRouter::Global();
      if (router == nullptr) {
        return false;
      }
      return router->PublishLoanedWithHandle(
          state_->backend, state_->pub_handle, state_->channel,
          std::move(borrowed), info);
    } catch (...) {
      return false;
    }
  }

 private:
  transport::MessageInfo MakeMessageInfo() {
    const uint64_t seq = state_->seq.fetch_add(1, std::memory_order_relaxed);
    transport::MessageInfo info(state_->sender_id, seq, state_->spare_id);
    info.set_send_time(Time::Now().ToNanosecond());
    return info;
  }

  std::shared_ptr<State> state_;
};

// Header-only inline reader for generated dynamic POD types (D).
//
// Start() requires a trusted zero-copy backend (Zenoh/local and unsupported
// backends are rejected) and an exact canonical channel. It subscribes through
// HybridTransportRouter::SubscribeScoped() with the backend pinned and explicit
// inline delivery (no queued/copied payloads) and Stop()/the destructor calls
// UnsubscribeScoped(). The callback receives a const D::View& that is valid
// ONLY for the duration of that callback; it must not be stored, copied out, or
// used after the callback returns. Callback exceptions are caught and do not
// propagate into the transport. Stop() is idempotent and safe to call from
// inside the callback; the backend handles self-callback unsubscription.
template <typename D>
class DynamicReader {
 public:
  using View = typename D::View;
  using Callback =
      std::function<void(const View&, const transport::MessageInfo&)>;

  DynamicReader() : state_(std::make_shared<State>()) {}
  DynamicReader(const DynamicReader&) = delete;
  DynamicReader& operator=(const DynamicReader&) = delete;

  DynamicReader(DynamicReader&& other) noexcept
      : state_(std::move(other.state_)) {
    other.state_.reset();
  }

  DynamicReader& operator=(DynamicReader&& other) noexcept {
    if (this != &other) {
      Stop();
      state_ = std::move(other.state_);
      other.state_.reset();
    }
    return *this;
  }

  ~DynamicReader() { Stop(); }

  template <typename CallbackT>
  bool Start(const transport::TransportBackendPtr& local,
             const std::string& channel, CallbackT&& callback) {
    auto state = state_;
    if (!state || !local ||
        !dynamic_channel_detail::IsCanonicalChannel(channel) ||
        !dynamic_channel_detail::IsUsableZeroCopyBackend(local)) {
      return false;
    }
    std::shared_ptr<Callback> cb;
    try {
      cb = std::make_shared<Callback>(std::forward<CallbackT>(callback));
    } catch (...) {
      return false;
    }
    if (!*cb) {
      return false;
    }
    auto* router = transport::HybridTransportRouter::Global();
    if (router == nullptr) {
      return false;
    }
    {
      std::lock_guard<std::mutex> lk(state->mtx);
      if (state->starting || state->sub_id != 0) {
        return false;
      }
      state->starting = true;
      state->active.store(true, std::memory_order_release);
    }

    transport::RawMessageCallback raw =
        [state, cb](const void* data, size_t size,
                    const transport::MessageInfo& info) {
          if (!state->active.load(std::memory_order_acquire)) {
            return;
          }
          try {
            if (data == nullptr || size == 0) {
              return;
            }
            auto view = D::Open(data, size);
            if (!view.has_value()) {
              return;
            }
            (*cb)(static_cast<const View&>(*view), info);
          } catch (...) {
          }
        };

    transport::HybridTransportRouter::SubscriptionId sub_id = 0;
    try {
      sub_id = router->SubscribeScoped(
          channel, std::move(raw), transport::TransportQos{}, nullptr, local,
          transport::DeliveryOptions{});
    } catch (...) {
      sub_id = 0;
    }

    bool started = false;
    {
      std::lock_guard<std::mutex> lk(state->mtx);
      state->starting = false;
      if (sub_id != 0 && state->active.load(std::memory_order_acquire)) {
        state->sub_id = sub_id;
        started = true;
      }
    }
    if (!started) {
      state->active.store(false, std::memory_order_release);
      if (sub_id != 0) {
        try {
          router->UnsubscribeScoped(sub_id);
        } catch (...) {
        }
      }
      return false;
    }
    return true;
  }

  bool Stop() {
    auto state = state_;
    if (!state) {
      return false;
    }
    transport::HybridTransportRouter::SubscriptionId sub_id = 0;
    bool was_active = false;
    {
      std::lock_guard<std::mutex> lk(state->mtx);
      was_active = state->starting || state->sub_id != 0 ||
                   state->active.load(std::memory_order_acquire);
      state->active.store(false, std::memory_order_release);
      if (state->sub_id != 0) {
        sub_id = state->sub_id;
        state->sub_id = 0;
      }
    }
    if (sub_id != 0) {
      auto* router = transport::HybridTransportRouter::Global();
      if (router != nullptr) {
        try {
          router->UnsubscribeScoped(sub_id);
        } catch (...) {
        }
      }
    }
    return was_active;
  }

  bool started() const {
    if (!state_) {
      return false;
    }
    std::lock_guard<std::mutex> lk(state_->mtx);
    return state_->sub_id != 0 || state_->starting;
  }

 private:
  struct State {
    std::mutex mtx;
    transport::HybridTransportRouter::SubscriptionId sub_id = 0;
    bool starting = false;
    std::atomic<bool> active{false};
  };

  std::shared_ptr<State> state_;
};

}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_NODE_DYNAMIC_CHANNEL_H_
