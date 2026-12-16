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

#ifndef CYBER_SERVICE_SERVICE_H_
#define CYBER_SERVICE_SERVICE_H_

#include <atomic>
#include <condition_variable>
#include <limits>
#include <list>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>

#include "cyber/common/types.h"
#include "cyber/message/message_traits.h"
#include "cyber/message/pod_traits.h"
#include "cyber/node/node_channel_impl.h"
#include "cyber/scheduler/scheduler.h"
#include "cyber/service/service_base.h"
#include "cyber/transport/backend/transport_backend.h"

namespace apollo {
namespace cyber {

/**
 * @class Service
 * @brief Service handles `Request` from the Client, and send a `Response` to
 * it.
 *
 * @tparam Request the request type
 * @tparam Response the response type
 */
template <typename Request, typename Response>
class Service : public ServiceBase {
 public:
  using ServiceCallback = std::function<void(const std::shared_ptr<Request>&,
                                             std::shared_ptr<Response>&)>;
  Service(const std::string& node_name, const std::string& service_name,
          const ServiceCallback& service_callback)
      : ServiceBase(service_name),
        node_name_(node_name),
        service_callback_(service_callback),
        request_channel_(service_name + SRV_CHANNEL_REQ_SUFFIX),
        response_channel_(service_name + SRV_CHANNEL_RES_SUFFIX) {}

  Service(const std::string& node_name, const std::string& service_name,
          ServiceCallback&& service_callback)
      : ServiceBase(service_name),
        node_name_(node_name),
        service_callback_(std::move(service_callback)),
        request_channel_(service_name + SRV_CHANNEL_REQ_SUFFIX),
        response_channel_(service_name + SRV_CHANNEL_RES_SUFFIX) {}

  Service() = delete;

  ~Service() { destroy(); }

  bool Init();
  void destroy();

  std::string ActiveBackendName() const {
    std::lock_guard<std::mutex> lk(plugin_mtx_);
    return plugin_backend_ != nullptr ? plugin_backend_->Name()
                                      : "cyber_default";
  }

 private:
  struct PluginRpcState {
    std::mutex mtx;
    std::condition_variable cv;
    bool alive = true;
    int in_flight = 0;
    std::unordered_map<std::thread::id, int> active_threads;
    std::mutex handle_request_mutex;
    ServiceCallback callback;
  };

  static bool DecodeMessage(const void* data, size_t size, Request* out) {
    if constexpr (message::IsPodMessageV<Request>) {
      bool ok = false;
      message::DispatchPodView<Request>(data, size,
                                        [&](const Request& view, bool) {
                                          *out = view;
                                          ok = true;
                                        });
      return ok;
    } else if constexpr (message::HasSerializer<Request>::value) {
      if (size > static_cast<size_t>(std::numeric_limits<int>::max())) {
        return false;
      }
      if (size == 0) {
        return message::ParseFromArray("", 0, out);
      }
      return data != nullptr &&
             message::ParseFromArray(data, static_cast<int>(size), out);
    } else {
      (void)data;
      (void)size;
      (void)out;
      return false;
    }
  }

  static bool EncodeMessage(const Response& msg, std::string* out) {
    if constexpr (message::IsPodMessageV<Response>) {
      const size_t alloc_size = message::PodWireAllocSize<Response>();
      out->resize(alloc_size);
      return message::WritePodInBuffer<Response>(
          reinterpret_cast<uint8_t*>(out->data()), out->size(), msg);
    } else if constexpr (message::HasSerializer<Response>::value) {
      return message::SerializeToString(msg, out);
    } else {
      (void)msg;
      (void)out;
      return false;
    }
  }

  void DrainPluginState(const std::shared_ptr<PluginRpcState>& state) {
    if (!state) return;
    const auto self_tid = std::this_thread::get_id();
    std::unique_lock<std::mutex> lk(state->mtx);
    state->cv.wait(lk, [&]() {
      auto it = state->active_threads.find(self_tid);
      const int self_cnt =
          (it == state->active_threads.end()) ? 0 : it->second;
      return state->in_flight == self_cnt;
    });
  }

  void HandleRequest(const std::shared_ptr<Request>& request,
                     const transport::MessageInfo& message_info);

  void SendResponse(const transport::MessageInfo& message_info,
                    const std::shared_ptr<Response>& response);

  bool IsInit(void) const {
    if (plugin_inited_.load(std::memory_order_acquire)) {
      return true;
    }
    return request_receiver_ != nullptr;
  }

  std::string node_name_;
  ServiceCallback service_callback_;

  std::function<void(const std::shared_ptr<Request>&,
                     const transport::MessageInfo&)>
      request_callback_;
  std::shared_ptr<transport::Transmitter<Response>> response_transmitter_;
  std::shared_ptr<transport::Receiver<Request>> request_receiver_;
  std::string request_channel_;
  std::string response_channel_;
  std::mutex service_handle_request_mutex_;

  mutable std::mutex plugin_mtx_;
  std::condition_variable plugin_init_cv_;
  bool plugin_init_in_progress_ = false;
  transport::TransportBackendPtr plugin_backend_;
  std::shared_ptr<PluginRpcState> plugin_rpc_state_;
  std::atomic<bool> plugin_inited_{false};

  std::atomic<bool> inited_{false};
  void Enqueue(std::function<void()>&& task);
  void Process();
  std::thread thread_;
  std::mutex queue_mutex_;
  std::condition_variable condition_;
  std::list<std::function<void()>> tasks_;
};

template <typename Request, typename Response>
void Service<Request, Response>::destroy() {
  transport::TransportBackendPtr backend_to_unreg;
  std::shared_ptr<PluginRpcState> state_to_drain;
  {
    std::lock_guard<std::mutex> lk(plugin_mtx_);
    plugin_inited_.store(false, std::memory_order_release);
    backend_to_unreg = std::move(plugin_backend_);
    // Copy (do not clear yet) so concurrent destroy() / ~Service() callers
    // also wait in DrainPluginState() until all in-flight callbacks finish.
    state_to_drain = plugin_rpc_state_;
  }
  if (state_to_drain) {
    {
      std::lock_guard<std::mutex> lk(state_to_drain->mtx);
      state_to_drain->alive = false;
    }
    if (backend_to_unreg) {
      backend_to_unreg->UnregisterService(service_name_);
    }
    DrainPluginState(state_to_drain);
    {
      std::lock_guard<std::mutex> lk(plugin_mtx_);
      if (plugin_rpc_state_ == state_to_drain && !plugin_init_in_progress_) {
        plugin_rpc_state_.reset();
      }
    }
  }

  inited_.store(false, std::memory_order_release);
  {
    std::lock_guard<std::mutex> lg(queue_mutex_);
    this->tasks_.clear();
  }
  condition_.notify_all();
  if (thread_.joinable()) {
    thread_.join();
  }
}

template <typename Request, typename Response>
inline void Service<Request, Response>::Enqueue(std::function<void()>&& task) {
  std::lock_guard<std::mutex> lg(queue_mutex_);
  tasks_.emplace_back(std::move(task));
  condition_.notify_one();
}

template <typename Request, typename Response>
void Service<Request, Response>::Process() {
  while (!cyber::IsShutdown()) {
    std::unique_lock<std::mutex> ul(queue_mutex_);
    condition_.wait(ul, [this]() {
      return !inited_.load(std::memory_order_acquire) || !this->tasks_.empty();
    });
    if (!inited_.load(std::memory_order_acquire)) {
      break;
    }
    if (!tasks_.empty()) {
      auto task = tasks_.front();
      tasks_.pop_front();
      ul.unlock();
      task();
    }
  }
}

template <typename Request, typename Response>
bool Service<Request, Response>::Init() {
  if (IsInit()) {
    return true;
  }

  // Zero-DDS V11 plugin RPC path (e.g., Zenoh Queryable) when routed via
  // HybridTransportRouter::Global().
  auto* router = transport::HybridTransportRouter::Global();
  router->EnsureEnvLoaded();
  if (!router->Authorize(transport::security::ResourceType::kRpc,
                         transport::security::AccessAction::kServe,
                         service_name_)) {
    AWARN << "ACL denied RPC serve for service '" << service_name_ << "'";
    return false;
  }
  auto routed_backend = router->ResolveBackend(service_name_);
  if (routed_backend != nullptr && routed_backend->SupportsRpc()) {
    constexpr bool kCanCodec =
        (message::HasSerializer<Request>::value ||
         message::IsPodMessageV<Request>) &&
        (message::HasSerializer<Response>::value ||
         message::IsPodMessageV<Response>);
    if constexpr (kCanCodec) {
      auto state = std::make_shared<PluginRpcState>();
      state->callback = service_callback_;
      {
        std::unique_lock<std::mutex> lk(plugin_mtx_);
        plugin_init_cv_.wait(lk, [&]() { return !plugin_init_in_progress_; });
        if (plugin_inited_.load(std::memory_order_acquire)) {
          return true;
        }
        plugin_init_in_progress_ = true;
        plugin_backend_ = routed_backend;
        plugin_rpc_state_ = state;
      }

      const bool registered = routed_backend->RegisterService(
          service_name_,
          [state](const void* req_data, size_t req_size,
                  std::string* out_resp_bytes) -> bool {
            if (out_resp_bytes == nullptr) {
              return false;
            }
            const auto tid = std::this_thread::get_id();
            {
              std::lock_guard<std::mutex> lk(state->mtx);
              if (!state->alive || !state->callback) {
                return false;
              }
              ++state->in_flight;
              ++state->active_threads[tid];
            }
            struct InFlightGuard {
              std::shared_ptr<PluginRpcState> s;
              std::thread::id t;
              ~InFlightGuard() {
                std::lock_guard<std::mutex> lk(s->mtx);
                --s->in_flight;
                auto it = s->active_threads.find(t);
                if (it != s->active_threads.end() && --it->second == 0) {
                  s->active_threads.erase(it);
                }
                if (s->in_flight == 0 || !s->alive) {
                  s->cv.notify_all();
                }
              }
            } guard{state, tid};

            auto req = std::make_shared<Request>();
            if (!DecodeMessage(req_data, req_size, req.get())) {
              return false;
            }
            auto resp = std::make_shared<Response>();
            {
              std::lock_guard<std::mutex> lk(state->handle_request_mutex);
              state->callback(req, resp);
            }
            if (!resp) {
              return false;
            }
            return EncodeMessage(*resp, out_resp_bytes);
          });

      bool destroyed_during_init = false;
      {
        std::lock_guard<std::mutex> lk(plugin_mtx_);
        plugin_init_in_progress_ = false;
        if (!registered) {
          if (plugin_rpc_state_ == state) {
            plugin_backend_.reset();
            plugin_rpc_state_.reset();
          }
          plugin_init_cv_.notify_all();
          return false;
        }
        {
          std::lock_guard<std::mutex> slk(state->mtx);
          destroyed_during_init = !state->alive;
        }
        if (destroyed_during_init) {
          if (plugin_rpc_state_ == state) {
            plugin_backend_.reset();
            plugin_rpc_state_.reset();
          }
        } else {
          plugin_inited_.store(true, std::memory_order_release);
        }
      }
      plugin_init_cv_.notify_all();

      if (destroyed_during_init) {
        routed_backend->UnregisterService(service_name_);
        DrainPluginState(state);
        return false;
      }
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
  role.set_channel_name(response_channel_);
  auto channel_id = common::GlobalData::RegisterChannel(response_channel_);
  role.set_channel_id(channel_id);
  role.mutable_qos_profile()->CopyFrom(
      transport::QosProfileConf::QOS_PROFILE_SERVICES_DEFAULT);
  auto transport = transport::Transport::Instance();
  response_transmitter_ =
      transport->CreateTransmitter<Response>(role, proto::OptionalMode::RTPS);
  if (response_transmitter_ == nullptr) {
    AERROR << " Create response pub failed.";
    return false;
  }

  request_callback_ =
      std::bind(&Service<Request, Response>::HandleRequest, this,
                std::placeholders::_1, std::placeholders::_2);

  role.set_channel_name(request_channel_);
  channel_id = common::GlobalData::RegisterChannel(request_channel_);
  role.set_channel_id(channel_id);
  request_receiver_ = transport->CreateReceiver<Request>(
      role,
      [=, this](const std::shared_ptr<Request>& request,
                const transport::MessageInfo& message_info,
                const proto::RoleAttributes& reader_attr) {
        (void)reader_attr;
        auto task = [this, request, message_info]() {
          this->HandleRequest(request, message_info);
        };
        Enqueue(std::move(task));
      },
      proto::OptionalMode::RTPS);
  if (request_receiver_ == nullptr) {
    AERROR << " Create request sub failed." << request_channel_;
    response_transmitter_.reset();
    return false;
  }
  inited_.store(true, std::memory_order_release);
  thread_ = std::thread(&Service<Request, Response>::Process, this);
  return true;
}

template <typename Request, typename Response>
void Service<Request, Response>::HandleRequest(
    const std::shared_ptr<Request>& request,
    const transport::MessageInfo& message_info) {
  if (!IsInit()) {
    return;
  }
  ADEBUG << "handling request:" << request_channel_;
  std::lock_guard<std::mutex> lk(service_handle_request_mutex_);
  auto response = std::make_shared<Response>();
  service_callback_(request, response);
  transport::MessageInfo msg_info(message_info);
  msg_info.set_sender_id(response_transmitter_->id());
  SendResponse(msg_info, response);
}

template <typename Request, typename Response>
void Service<Request, Response>::SendResponse(
    const transport::MessageInfo& message_info,
    const std::shared_ptr<Response>& response) {
  if (!IsInit()) {
    return;
  }
  response_transmitter_->Transmit(response, message_info);
}

}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_SERVICE_SERVICE_H_
