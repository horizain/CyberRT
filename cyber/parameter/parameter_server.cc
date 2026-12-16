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
#include "cyber/parameter/parameter_server.h"

#include <exception>
#include <utility>

#include "cyber/common/log.h"
#include "cyber/node/node.h"
#include "cyber/parameter/parameter_service_names.h"
#include "cyber/transport/backend/transport_backend.h"

namespace apollo {
namespace cyber {

ParameterServer::ParameterServer(const std::shared_ptr<Node>& node)
    : node_(node) {
  if (!node_) {
    AERROR << "ParameterServer initialized with null Node.";
    return;
  }
  auto name = node_->Name();
  param_event_writer_ =
      node_->CreateWriter<Param>(FixParameterEventsChannelName(name));

  get_parameter_service_ = node_->CreateService<ParamName, Param>(
      FixParameterServiceName(name, GET_PARAMETER_SERVICE_NAME),
      [this](const std::shared_ptr<ParamName>& request,
             std::shared_ptr<Param>& response) {
        if (!request || !response) {
          return;
        }
        if (!transport::HybridTransportRouter::Global()->Authorize(
                transport::security::ResourceType::kParam,
                transport::security::AccessAction::kRead, request->value())) {
          AWARN << "ACL denied parameter read for '" << request->value() << "'";
          return;
        }
        std::lock_guard<std::mutex> lock(param_map_mutex_);
        auto it = param_map_.find(request->value());
        if (it != param_map_.end()) {
          response->CopyFrom(it->second);
        } else {
          AINFO << "GetParameterService: [" << request->value() << "] not set";
        }
      });

  set_parameter_service_ = node_->CreateService<Param, BoolResult>(
      FixParameterServiceName(name, SET_PARAMETER_SERVICE_NAME),
      [this](const std::shared_ptr<Param>& request,
             std::shared_ptr<BoolResult>& response) {
        if (!request || !response) {
          return;
        }
        if (!transport::HybridTransportRouter::Global()->Authorize(
                transport::security::ResourceType::kParam,
                transport::security::AccessAction::kWrite, request->name())) {
          AWARN << "ACL denied parameter write for '" << request->name() << "'";
          response->set_value(false);
          return;
        }
        Param updated;
        {
          std::lock_guard<std::mutex> lock(param_map_mutex_);
          param_map_[request->name()] = *request;
          updated = *request;
        }
        response->set_value(true);
        NotifyParameterChanged(updated);
      });

  list_parameters_service_ = node_->CreateService<NodeName, Params>(
      FixParameterServiceName(name, LIST_PARAMETERS_SERVICE_NAME),
      [this](const std::shared_ptr<NodeName>& request,
             std::shared_ptr<Params>& response) {
        (void)request;
        if (!response) {
          return;
        }
        std::vector<Param> snapshot;
        {
          std::lock_guard<std::mutex> lock(param_map_mutex_);
          snapshot.reserve(param_map_.size());
          for (const auto& item : param_map_) {
            snapshot.push_back(item.second);
          }
        }
        auto* router = transport::HybridTransportRouter::Global();
        for (const auto& item : snapshot) {
          if (!router->Authorize(transport::security::ResourceType::kParam,
                                 transport::security::AccessAction::kRead,
                                 item.name())) {
            continue;
          }
          auto* param = response->add_param();
          param->CopyFrom(item);
        }
      });

  // All-or-nothing initialization: tear down partial state if any core RPC
  // service failed to register.
  if (!IsReady()) {
    if (get_parameter_service_) {
      get_parameter_service_->destroy();
      get_parameter_service_.reset();
    }
    if (set_parameter_service_) {
      set_parameter_service_->destroy();
      set_parameter_service_.reset();
    }
    if (list_parameters_service_) {
      list_parameters_service_->destroy();
      list_parameters_service_.reset();
    }
    if (param_event_writer_) {
      param_event_writer_->Shutdown();
      param_event_writer_.reset();
    }
  }
}

ParameterServer::~ParameterServer() {
  if (get_parameter_service_) {
    get_parameter_service_->destroy();
  }
  if (set_parameter_service_) {
    set_parameter_service_->destroy();
  }
  if (list_parameters_service_) {
    list_parameters_service_->destroy();
  }
  {
    std::lock_guard<std::mutex> lock(callback_mutex_);
    on_param_changed_ = nullptr;
  }
  if (param_event_writer_) {
    param_event_writer_->Shutdown();
  }
}

bool ParameterServer::IsReady() const {
  return get_parameter_service_ != nullptr &&
         set_parameter_service_ != nullptr &&
         list_parameters_service_ != nullptr;
}

std::string ParameterServer::ActiveBackendName() const {
  if (get_parameter_service_ != nullptr) {
    return get_parameter_service_->ActiveBackendName();
  }
  return "none";
}

void ParameterServer::SetOnParameterChanged(ParamChangedCallback callback) {
  std::lock_guard<std::mutex> lock(callback_mutex_);
  on_param_changed_ = std::move(callback);
}

void ParameterServer::NotifyParameterChanged(const Param& param_proto) {
  // Snapshot writer & callback before invoking user callback so that even if
  // cb() re-entrantly destroys ParameterServer, no member of `this` is touched
  // afterwards.
  auto writer = param_event_writer_;
  ParamChangedCallback cb;
  {
    std::lock_guard<std::mutex> lock(callback_mutex_);
    cb = on_param_changed_;
  }
  if (writer &&
      transport::HybridTransportRouter::Global()->Authorize(
          transport::security::ResourceType::kParam,
          transport::security::AccessAction::kRead, param_proto.name())) {
    auto msg = std::make_shared<Param>(param_proto);
    writer->Write(msg);
  }
  if (cb) {
    Parameter param;
    param.FromProtoParam(param_proto);
    try {
      cb(param);
    } catch (const std::exception& e) {
      AERROR << "ParameterServer on_param_changed callback threw: " << e.what();
    } catch (...) {
      AERROR << "ParameterServer on_param_changed callback threw unknown "
                "exception.";
    }
  }
}

void ParameterServer::SetParameter(const Parameter& parameter) {
  Param proto_param = parameter.ToProtoParam();
  {
    std::lock_guard<std::mutex> lock(param_map_mutex_);
    param_map_[parameter.Name()] = proto_param;
  }
  NotifyParameterChanged(proto_param);
}

bool ParameterServer::GetParameter(const std::string& parameter_name,
                                   Parameter* parameter) {
  if (parameter == nullptr) {
    return false;
  }
  std::lock_guard<std::mutex> lock(param_map_mutex_);
  auto ite = param_map_.find(parameter_name);
  if (ite == param_map_.end()) {
    return false;
  }
  parameter->FromProtoParam(ite->second);
  return true;
}

void ParameterServer::ListParameters(std::vector<Parameter>* parameters) {
  if (parameters == nullptr) {
    return;
  }
  std::lock_guard<std::mutex> lock(param_map_mutex_);
  for (const auto& item : param_map_) {
    Parameter parameter;
    parameter.FromProtoParam(item.second);
    parameters->emplace_back(parameter);
  }
}

}  // namespace cyber
}  // namespace apollo
