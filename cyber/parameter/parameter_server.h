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

#ifndef CYBER_PARAMETER_PARAMETER_SERVER_H_
#define CYBER_PARAMETER_PARAMETER_SERVER_H_

#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include "cyber/proto/parameter.pb.h"

#include "cyber/node/writer.h"
#include "cyber/parameter/parameter.h"
#include "cyber/service/service.h"

namespace apollo {
namespace cyber {

class Node;

/**
 * @class ParameterServer
 * @brief Parameter Service backed by CyberRT Service/Client (supports both
 * zero-DDS V11 Zenoh Queryable RPC and legacy RTPS) plus live parameter change
 * push events over the node's parameter_events channel.
 */
class ParameterServer {
 public:
  using Param = apollo::cyber::proto::Param;
  using NodeName = apollo::cyber::proto::NodeName;
  using ParamName = apollo::cyber::proto::ParamName;
  using BoolResult = apollo::cyber::proto::BoolResult;
  using Params = apollo::cyber::proto::Params;
  using ParamChangedCallback = std::function<void(const Parameter&)>;

  explicit ParameterServer(const std::shared_ptr<Node>& node);
  ~ParameterServer();

  ParameterServer(const ParameterServer&) = delete;
  ParameterServer& operator=(const ParameterServer&) = delete;
  ParameterServer(ParameterServer&&) = delete;
  ParameterServer& operator=(ParameterServer&&) = delete;

  bool IsReady() const;
  std::string ActiveBackendName() const;

  void SetParameter(const Parameter& parameter);
  bool GetParameter(const std::string& parameter_name, Parameter* parameter);
  void ListParameters(std::vector<Parameter>* parameters);

  // Register a fast, non-blocking callback invoked whenever a parameter is
  // updated (locally via SetParameter or remotely via ParameterClient).
  void SetOnParameterChanged(ParamChangedCallback callback);

 private:
  void NotifyParameterChanged(const Param& param_proto);

  // Declaration order matters: node_, data maps, callback, and writer must
  // outlive the three Service handles (destroyed in reverse order even if the
  // constructor unwinds on an exception).
  std::shared_ptr<Node> node_;
  std::mutex param_map_mutex_;
  std::unordered_map<std::string, Param> param_map_;

  std::mutex callback_mutex_;
  ParamChangedCallback on_param_changed_;
  std::shared_ptr<Writer<Param>> param_event_writer_;

  std::shared_ptr<Service<ParamName, Param>> get_parameter_service_;
  std::shared_ptr<Service<Param, BoolResult>> set_parameter_service_;
  std::shared_ptr<Service<NodeName, Params>> list_parameters_service_;
};

}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_PARAMETER_PARAMETER_SERVER_H_
