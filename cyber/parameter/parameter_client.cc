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

#include "cyber/parameter/parameter_client.h"

#include <exception>
#include <utility>

#include "cyber/common/log.h"
#include "cyber/node/node.h"
#include "cyber/parameter/parameter_service_names.h"

namespace apollo {
namespace cyber {

ParameterClient::ParameterClient(const std::shared_ptr<Node>& node,
                                 const std::string& service_node_name)
    : node_(node), service_node_name_(service_node_name) {
  if (!node_) {
    AERROR << "ParameterClient initialized with null Node.";
    return;
  }
  get_parameter_client_ = node_->CreateClient<ParamName, Param>(
      FixParameterServiceName(service_node_name, GET_PARAMETER_SERVICE_NAME));

  set_parameter_client_ = node_->CreateClient<Param, BoolResult>(
      FixParameterServiceName(service_node_name, SET_PARAMETER_SERVICE_NAME));

  list_parameters_client_ = node_->CreateClient<NodeName, Params>(
      FixParameterServiceName(service_node_name, LIST_PARAMETERS_SERVICE_NAME));

  // All-or-nothing initialization: clean up partial clients on failure.
  if (!IsReady()) {
    if (get_parameter_client_) {
      get_parameter_client_->Destroy();
      get_parameter_client_.reset();
    }
    if (set_parameter_client_) {
      set_parameter_client_->Destroy();
      set_parameter_client_.reset();
    }
    if (list_parameters_client_) {
      list_parameters_client_->Destroy();
      list_parameters_client_.reset();
    }
  }
}

ParameterClient::~ParameterClient() {
  closing_.store(true, std::memory_order_release);
  StopWatching();
  if (get_parameter_client_) {
    get_parameter_client_->Destroy();
  }
  if (set_parameter_client_) {
    set_parameter_client_->Destroy();
  }
  if (list_parameters_client_) {
    list_parameters_client_->Destroy();
  }
}

bool ParameterClient::IsReady() const {
  return get_parameter_client_ != nullptr &&
         set_parameter_client_ != nullptr &&
         list_parameters_client_ != nullptr;
}

std::string ParameterClient::ActiveBackendName() const {
  if (get_parameter_client_ != nullptr) {
    return get_parameter_client_->ActiveBackendName();
  }
  return "none";
}

void ParameterClient::SetDefaultTimeoutMs(uint64_t timeout_ms) {
  default_timeout_ms_.store(timeout_ms == 0 ? 1 : timeout_ms,
                            std::memory_order_relaxed);
}

uint64_t ParameterClient::DefaultTimeoutMs() const {
  return default_timeout_ms_.load(std::memory_order_relaxed);
}

bool ParameterClient::GetParameter(const std::string& param_name,
                                   Parameter* parameter) {
  return GetParameterMs(param_name, parameter, DefaultTimeoutMs());
}

bool ParameterClient::GetParameterMs(const std::string& param_name,
                                     Parameter* parameter,
                                     uint64_t timeout_ms) {
  if (!get_parameter_client_ || parameter == nullptr) {
    return false;
  }
  auto request = std::make_shared<ParamName>();
  request->set_value(param_name);
  auto response = get_parameter_client_->SendRequestMs(request, timeout_ms);
  if (response == nullptr) {
    AERROR << "Call " << get_parameter_client_->ServiceName() << " for param '"
           << param_name << "' failed (timeout_ms=" << timeout_ms << ")";
    return false;
  }
  if (response->type() == ParamType::NOT_SET) {
    AWARN << "Parameter " << param_name << " not exists yet.";
    return false;
  }
  parameter->FromProtoParam(*response);
  return true;
}

bool ParameterClient::SetParameter(const Parameter& parameter) {
  return SetParameterMs(parameter, DefaultTimeoutMs());
}

bool ParameterClient::SetParameterMs(const Parameter& parameter,
                                     uint64_t timeout_ms) {
  if (!set_parameter_client_) {
    return false;
  }
  auto request = std::make_shared<Param>(parameter.ToProtoParam());
  auto response = set_parameter_client_->SendRequestMs(request, timeout_ms);
  if (response == nullptr) {
    AERROR << "Call " << set_parameter_client_->ServiceName() << " for param '"
           << parameter.Name() << "' failed (timeout_ms=" << timeout_ms << ")";
    return false;
  }
  return response->value();
}

bool ParameterClient::ListParameters(std::vector<Parameter>* parameters) {
  return ListParametersMs(parameters, DefaultTimeoutMs());
}

bool ParameterClient::ListParametersMs(std::vector<Parameter>* parameters,
                                       uint64_t timeout_ms) {
  if (!list_parameters_client_ || !node_ || parameters == nullptr) {
    return false;
  }
  auto request = std::make_shared<NodeName>();
  request->set_value(node_->Name());
  auto response = list_parameters_client_->SendRequestMs(request, timeout_ms);
  if (response == nullptr) {
    AERROR << "Call " << list_parameters_client_->ServiceName()
           << " failed (timeout_ms=" << timeout_ms << ")";
    return false;
  }
  for (const auto& param : response->param()) {
    Parameter parameter;
    parameter.FromProtoParam(param);
    parameters->emplace_back(parameter);
  }
  return true;
}

bool ParameterClient::WatchParameters(ParamChangedCallback callback) {
  if (!node_ || !callback || closing_.load(std::memory_order_acquire)) {
    return false;
  }
  StopWatching();

  uint64_t my_gen = 0;
  {
    std::lock_guard<std::mutex> lk(watch_mutex_);
    if (closing_.load(std::memory_order_acquire)) {
      return false;
    }
    my_gen = ++watch_generation_;
  }

  const std::string events_channel =
      FixParameterEventsChannelName(service_node_name_);
  auto reader = node_->CreateReader<Param>(
      events_channel,
      [cb = std::move(callback)](const std::shared_ptr<Param>& msg) {
        if (!msg) return;
        Parameter param;
        param.FromProtoParam(*msg);
        try {
          cb(param);
        } catch (const std::exception& e) {
          AERROR << "ParameterClient WatchParameters callback threw: "
                 << e.what();
        } catch (...) {
          AERROR << "ParameterClient WatchParameters callback threw unknown "
                    "exception.";
        }
      });
  if (!reader) {
    return false;
  }

  bool superseded = false;
  {
    std::lock_guard<std::mutex> lk(watch_mutex_);
    if (closing_.load(std::memory_order_acquire) ||
        watch_generation_ != my_gen || param_event_reader_ != nullptr) {
      superseded = true;
    } else {
      param_event_reader_ = reader;
      watched_channel_ = events_channel;
    }
  }
  if (superseded) {
    reader->Shutdown();
    node_->DeleteReader(events_channel);
    return false;
  }
  return true;
}

void ParameterClient::StopWatching() {
  std::shared_ptr<Reader<Param>> old_reader;
  std::string old_channel;
  {
    std::lock_guard<std::mutex> lk(watch_mutex_);
    ++watch_generation_;
    old_reader = std::move(param_event_reader_);
    old_channel = std::move(watched_channel_);
  }
  if (old_reader) {
    old_reader->Shutdown();
    if (node_ && !old_channel.empty()) {
      node_->DeleteReader(old_channel);
    }
  }
}

}  // namespace cyber
}  // namespace apollo
