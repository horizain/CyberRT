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

#ifndef CYBER_SERVICE_CLIENT_H_
#define CYBER_SERVICE_CLIENT_H_

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <future>
#include <thread>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <tuple>
#include <unordered_map>
#include <utility>
#include <vector>

#include "cyber/common/log.h"
#include "cyber/common/types.h"
#include "cyber/message/message_traits.h"
#include "cyber/message/pod_traits.h"
#include "cyber/node/node_channel_impl.h"
#include "cyber/service/client_base.h"
#include "cyber/transport/backend/transport_backend.h"

namespace apollo {
namespace cyber {

/**
 * @class Client
 * @brief Client gets `Response` from a responding `Service` by sending a
 * Request.
 */
template <typename Request, typename Response>
class Client : public ClientBase {
 public:
  using SharedRequest = typename std::shared_ptr<Request>;
  using SharedResponse = typename std::shared_ptr<Response>;
  using Promise = std::promise<SharedResponse>;
  using SharedPromise = std::shared_ptr<Promise>;
  using SharedFuture = std::shared_future<SharedResponse>;
  using CallbackType = std::function<void(SharedFuture)>;

  Client(const std::string& node_name, const std::string& service_name)
      : ClientBase(service_name),
        node_name_(node_name),
        request_channel_(service_name + SRV_CHANNEL_REQ_SUFFIX),
        response_channel_(service_name + SRV_CHANNEL_RES_SUFFIX),
        sequence_number_(0) {}

  Client() = delete;

  virtual ~Client() { Destroy(); }

  bool Init();

  SharedResponse SendRequest(
      SharedRequest request,
      const std::chrono::seconds& timeout_s = std::chrono::seconds(5));

  SharedResponse SendRequest(
      const Request& request,
      const std::chrono::seconds& timeout_s = std::chrono::seconds(5));

  // Sub-second RPC timeout helper (milliseconds) for real-time robotics calls.
  SharedResponse SendRequestMs(SharedRequest request, uint64_t timeout_ms);
  SharedResponse SendRequestMs(const Request& request, uint64_t timeout_ms);

  SharedFuture AsyncSendRequest(SharedRequest request);
  SharedFuture AsyncSendRequest(const Request& request);
  SharedFuture AsyncSendRequest(SharedRequest request, CallbackType&& cb);
  SharedFuture AsyncSendRequest(SharedRequest request, uint64_t timeout_ms,
                                CallbackType&& cb);

  bool ServiceIsReady() const;
  void Destroy();

  std::string ActiveBackendName() const {
    std::lock_guard<std::mutex> lk(plugin_mtx_);
    return plugin_backend_ != nullptr ? plugin_backend_->Name()
                                      : "cyber_default";
  }

  template <typename RatioT = std::milli>
  bool WaitForService(std::chrono::duration<int64_t, RatioT> timeout =
                          std::chrono::duration<int64_t, RatioT>(-1)) {
    if (plugin_inited_.load(std::memory_order_acquire)) {
      return true;
    }
    return WaitForServiceNanoseconds(
        std::chrono::duration_cast<std::chrono::nanoseconds>(timeout));
  }

 private:
  static bool EncodeRequest(const Request& msg, std::string* out) {
    if constexpr (message::IsPodMessageV<Request>) {
      const size_t alloc_size = message::PodWireAllocSize<Request>();
      out->resize(alloc_size);
      return message::WritePodInBuffer<Request>(
          reinterpret_cast<uint8_t*>(out->data()), out->size(), msg);
    } else if constexpr (message::HasSerializer<Request>::value) {
      return message::SerializeToString(msg, out);
    } else {
      (void)msg;
      (void)out;
      return false;
    }
  }

  static bool DecodeResponse(const std::string& bytes, Response* out) {
    if constexpr (message::IsPodMessageV<Response>) {
      bool ok = false;
      message::DispatchPodView<Response>(bytes.data(), bytes.size(),
                                         [&](const Response& view, bool) {
                                           *out = view;
                                           ok = true;
                                         });
      return ok;
    } else if constexpr (message::HasSerializer<Response>::value) {
      if (bytes.size() > static_cast<size_t>(std::numeric_limits<int>::max())) {
        return false;
      }
      return message::ParseFromArray(bytes.data(),
                                     static_cast<int>(bytes.size()), out);
    } else {
      (void)bytes;
      (void)out;
      return false;
    }
  }

  void HandleResponse(const std::shared_ptr<Response>& response,
                      const transport::MessageInfo& request_info);

  bool IsInit(void) const {
    if (plugin_inited_.load(std::memory_order_acquire)) {
      return true;
    }
    return response_receiver_ != nullptr;
  }

  std::string node_name_;

  std::function<void(const std::shared_ptr<Response>&,
                     const transport::MessageInfo&)>
      response_callback_;

  std::unordered_map<uint64_t,
                     std::tuple<SharedPromise, CallbackType, SharedFuture>>
      pending_requests_;
  std::mutex pending_requests_mutex_;

  std::shared_ptr<transport::Transmitter<Request>> request_transmitter_;
  std::shared_ptr<transport::Receiver<Response>> response_receiver_;
  std::string request_channel_;
  std::string response_channel_;

  struct ClientAsyncState {
    static constexpr int kMaxInFlight = 64;
    std::mutex mtx;
    std::condition_variable cv;
    bool destroyed = false;
    int in_flight = 0;
    std::unordered_map<std::thread::id, int> active_threads;
  };

  static uint64_t ClampTimeoutMs(uint64_t timeout_ms) {
    constexpr uint64_t kMaxSignedMs =
        static_cast<uint64_t>(std::numeric_limits<int64_t>::max());
    if (timeout_ms == 0) return 1;
    return std::min<uint64_t>(timeout_ms, kMaxSignedMs);
  }

  mutable std::mutex plugin_mtx_;
  transport::TransportBackendPtr plugin_backend_;
  std::shared_ptr<ClientAsyncState> async_state_;
  std::atomic<bool> plugin_inited_{false};

  transport::Identity writer_id_;
  uint64_t sequence_number_;
};

template <typename Request, typename Response>
void Client<Request, Response>::Destroy() {
  std::shared_ptr<ClientAsyncState> state_to_drain;
  {
    std::lock_guard<std::mutex> lk(plugin_mtx_);
    plugin_inited_.store(false, std::memory_order_release);
    plugin_backend_.reset();
    // Copy (do not clear yet) so concurrent Destroy() / ~Client() callers all
    // wait until in-flight async calls finish draining.
    state_to_drain = async_state_;
  }
  if (state_to_drain) {
    const auto self_tid = std::this_thread::get_id();
    std::unique_lock<std::mutex> lk(state_to_drain->mtx);
    state_to_drain->destroyed = true;
    state_to_drain->cv.wait(lk, [&]() {
      auto it = state_to_drain->active_threads.find(self_tid);
      const int self_cnt =
          (it == state_to_drain->active_threads.end()) ? 0 : it->second;
      return state_to_drain->in_flight <= self_cnt;
    });
    const bool drained_completely = (state_to_drain->in_flight == 0);
    lk.unlock();
    if (drained_completely) {
      std::lock_guard<std::mutex> plk(plugin_mtx_);
      if (async_state_ == state_to_drain) {
        async_state_.reset();
      }
    }
  }
}

template <typename Request, typename Response>
bool Client<Request, Response>::Init() {
  if (IsInit()) {
    return true;
  }

  // Zero-DDS V11 plugin RPC path (e.g., Zenoh z_get) when routed via
  // HybridTransportRouter::Global().
  transport::HybridTransportRouter::Global()->EnsureEnvLoaded();
  auto routed_backend =
      transport::HybridTransportRouter::Global()->ResolveBackend(service_name_);
  if (routed_backend != nullptr && routed_backend->SupportsRpc()) {
    constexpr bool kCanCodec =
        (message::HasSerializer<Request>::value ||
         message::IsPodMessageV<Request>) &&
        (message::HasSerializer<Response>::value ||
         message::IsPodMessageV<Response>);
    if constexpr (kCanCodec) {
      std::lock_guard<std::mutex> lk(plugin_mtx_);
      plugin_backend_ = std::move(routed_backend);
      async_state_ = std::make_shared<ClientAsyncState>();
      plugin_inited_.store(true, std::memory_order_release);
      return true;
    } else {
      AWARN << "Routed RPC backend '" << routed_backend->Name()
            << "' active for service '" << service_name_
            << "', but Request/Response types lack serializer/POD traits; "
               "falling back to legacy RTPS.";
    }
  }

  proto::RoleAttributes role;
  role.set_node_name(node_name_);
  role.set_channel_name(request_channel_);
  auto channel_id = common::GlobalData::RegisterChannel(request_channel_);
  role.set_channel_id(channel_id);
  role.mutable_qos_profile()->CopyFrom(
      transport::QosProfileConf::QOS_PROFILE_SERVICES_DEFAULT);
  auto transport = transport::Transport::Instance();
  request_transmitter_ =
      transport->CreateTransmitter<Request>(role, proto::OptionalMode::RTPS);
  if (request_transmitter_ == nullptr) {
    AERROR << "Create request pub failed.";
    return false;
  }
  writer_id_ = request_transmitter_->id();

  response_callback_ =
      std::bind(&Client<Request, Response>::HandleResponse, this,
                std::placeholders::_1, std::placeholders::_2);

  role.set_channel_name(response_channel_);
  channel_id = common::GlobalData::RegisterChannel(response_channel_);
  role.set_channel_id(channel_id);
  response_receiver_ = transport->CreateReceiver<Response>(
      role,
      [=, this](const std::shared_ptr<Response>& response,
                const transport::MessageInfo& message_info,
                const proto::RoleAttributes& reader_attr) {
        (void)reader_attr;
        response_callback_(response, message_info);
      },
      proto::OptionalMode::RTPS);
  if (response_receiver_ == nullptr) {
    AERROR << "Create response sub failed.";
    request_transmitter_.reset();
    return false;
  }
  return true;
}

template <typename Request, typename Response>
typename Client<Request, Response>::SharedResponse
Client<Request, Response>::SendRequestMs(SharedRequest request,
                                         uint64_t timeout_ms) {
  if (!IsInit() || !request) {
    return nullptr;
  }
  transport::TransportBackendPtr backend;
  {
    std::lock_guard<std::mutex> lk(plugin_mtx_);
    backend = plugin_backend_;
  }
  if (backend != nullptr) {
    if (!transport::HybridTransportRouter::Global()->Authorize(
            transport::security::ResourceType::kRpc,
            transport::security::AccessAction::kCall, service_name_)) {
      AWARN << "ACL denied RPC call for service '" << service_name_ << "'";
      return nullptr;
    }
    std::string req_bytes;
    if (!EncodeRequest(*request, &req_bytes)) {
      return nullptr;
    }
    std::string resp_bytes;
    const uint64_t effective_ms = ClampTimeoutMs(timeout_ms);
    if (!backend->CallService(service_name_, req_bytes.data(), req_bytes.size(),
                              effective_ms, &resp_bytes)) {
      return nullptr;
    }
    auto resp = std::make_shared<Response>();
    if (!DecodeResponse(resp_bytes, resp.get())) {
      return nullptr;
    }
    return resp;
  }

  auto future = AsyncSendRequest(std::move(request));
  if (!future.valid()) {
    return nullptr;
  }
  const int64_t clamped_ms = static_cast<int64_t>(ClampTimeoutMs(timeout_ms));
  auto status = future.wait_for(std::chrono::milliseconds(clamped_ms));
  if (status == std::future_status::ready) {
    return future.get();
  }
  return nullptr;
}

template <typename Request, typename Response>
typename Client<Request, Response>::SharedResponse
Client<Request, Response>::SendRequestMs(const Request& request,
                                         uint64_t timeout_ms) {
  if (!IsInit()) {
    return nullptr;
  }
  return SendRequestMs(std::make_shared<Request>(request), timeout_ms);
}

template <typename Request, typename Response>
typename Client<Request, Response>::SharedResponse
Client<Request, Response>::SendRequest(SharedRequest request,
                                       const std::chrono::seconds& timeout_s) {
  if (!IsInit() || !request) {
    return nullptr;
  }
  constexpr int64_t kMaxSec = std::numeric_limits<int64_t>::max() / 1000;
  const int64_t sec = std::clamp<int64_t>(timeout_s.count(), 0, kMaxSec);
  const uint64_t ms = (sec == 0) ? 1 : static_cast<uint64_t>(sec) * 1000ULL;
  return SendRequestMs(std::move(request), ms);
}

template <typename Request, typename Response>
typename Client<Request, Response>::SharedResponse
Client<Request, Response>::SendRequest(const Request& request,
                                       const std::chrono::seconds& timeout_s) {
  if (!IsInit()) {
    return nullptr;
  }
  return SendRequest(std::make_shared<Request>(request), timeout_s);
}

template <typename Request, typename Response>
typename Client<Request, Response>::SharedFuture
Client<Request, Response>::AsyncSendRequest(const Request& request) {
  if (!IsInit()) {
    return std::shared_future<std::shared_ptr<Response>>();
  }
  return AsyncSendRequest(std::make_shared<Request>(request));
}

template <typename Request, typename Response>
typename Client<Request, Response>::SharedFuture
Client<Request, Response>::AsyncSendRequest(SharedRequest request) {
  return AsyncSendRequest(std::move(request), 5000, [](SharedFuture) {});
}

template <typename Request, typename Response>
typename Client<Request, Response>::SharedFuture
Client<Request, Response>::AsyncSendRequest(SharedRequest request,
                                            CallbackType&& cb) {
  return AsyncSendRequest(std::move(request), 5000,
                          std::forward<CallbackType>(cb));
}

template <typename Request, typename Response>
typename Client<Request, Response>::SharedFuture
Client<Request, Response>::AsyncSendRequest(SharedRequest request,
                                            uint64_t timeout_ms,
                                            CallbackType&& cb) {
  if (!IsInit() || !request) {
    return std::shared_future<std::shared_ptr<Response>>();
  }
  if (!transport::HybridTransportRouter::Global()->Authorize(
          transport::security::ResourceType::kRpc,
          transport::security::AccessAction::kCall, service_name_)) {
    AWARN << "ACL denied async RPC call for service '" << service_name_ << "'";
    return std::shared_future<std::shared_ptr<Response>>();
  }

  transport::TransportBackendPtr backend;
  std::shared_ptr<ClientAsyncState> state;
  {
    std::lock_guard<std::mutex> lk(plugin_mtx_);
    backend = plugin_backend_;
    state = async_state_;
  }
  if (backend != nullptr && state != nullptr) {
    std::string req_bytes;
    if (!EncodeRequest(*request, &req_bytes)) {
      return std::shared_future<std::shared_ptr<Response>>();
    }
    {
      std::lock_guard<std::mutex> lk(state->mtx);
      if (state->destroyed ||
          state->in_flight >= ClientAsyncState::kMaxInFlight) {
        return std::shared_future<std::shared_ptr<Response>>();
      }
      ++state->in_flight;
    }

    SharedPromise call_promise = std::make_shared<Promise>();
    SharedFuture f(call_promise->get_future());
    const std::string svc_name = service_name_;
    const uint64_t effective_ms = ClampTimeoutMs(timeout_ms);
    CallbackType cb_copy = std::forward<CallbackType>(cb);

    try {
      std::thread([state, backend = std::move(backend), svc_name,
                   req_bytes = std::move(req_bytes), effective_ms,
                   call_promise = std::move(call_promise),
                   cb_copy = std::move(cb_copy), f]() mutable {
        const auto tid = std::this_thread::get_id();
        {
          std::lock_guard<std::mutex> lk(state->mtx);
          ++state->active_threads[tid];
        }
        struct AsyncGuard {
          std::shared_ptr<ClientAsyncState> s;
          std::thread::id t;
          ~AsyncGuard() {
            std::lock_guard<std::mutex> lk(s->mtx);
            --s->in_flight;
            auto it = s->active_threads.find(t);
            if (it != s->active_threads.end() && --it->second == 0) {
              s->active_threads.erase(it);
            }
            if (s->in_flight == 0 || s->destroyed) {
              s->cv.notify_all();
            }
          }
        } guard{state, tid};

        SharedResponse resp;
        std::string resp_bytes;
        if (backend->CallService(svc_name, req_bytes.data(), req_bytes.size(),
                                 effective_ms, &resp_bytes)) {
          auto decoded = std::make_shared<Response>();
          if (DecodeResponse(resp_bytes, decoded.get())) {
            resp = std::move(decoded);
          }
        }
        call_promise->set_value(resp);
        if (cb_copy) {
          cb_copy(f);
        }
      }).detach();
    } catch (...) {
      std::lock_guard<std::mutex> lk(state->mtx);
      --state->in_flight;
      if (state->in_flight == 0 || state->destroyed) {
        state->cv.notify_all();
      }
      return std::shared_future<std::shared_ptr<Response>>();
    }
    return f;
  }

  std::lock_guard<std::mutex> lock(pending_requests_mutex_);
  sequence_number_++;
  transport::MessageInfo info(writer_id_, sequence_number_, writer_id_);
  request_transmitter_->Transmit(request, info);
  SharedPromise call_promise = std::make_shared<Promise>();
  SharedFuture f(call_promise->get_future());
  pending_requests_[info.seq_num()] =
      std::make_tuple(call_promise, std::forward<CallbackType>(cb), f);
  return f;
}

template <typename Request, typename Response>
bool Client<Request, Response>::ServiceIsReady() const {
  return IsInit();
}

template <typename Request, typename Response>
void Client<Request, Response>::HandleResponse(
    const std::shared_ptr<Response>& response,
    const transport::MessageInfo& request_header) {
  ADEBUG << "client recv response.";
  std::lock_guard<std::mutex> lock(pending_requests_mutex_);
  if (request_header.spare_id() != writer_id_) {
    return;
  }
  uint64_t sequence_number = request_header.seq_num();
  if (this->pending_requests_.count(sequence_number) == 0) {
    return;
  }
  auto tuple = this->pending_requests_[sequence_number];
  auto call_promise = std::get<0>(tuple);
  auto callback = std::get<1>(tuple);
  auto future = std::get<2>(tuple);
  this->pending_requests_.erase(sequence_number);
  call_promise->set_value(response);
  callback(future);
}

}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_SERVICE_CLIENT_H_
