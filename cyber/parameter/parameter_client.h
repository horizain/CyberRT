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

#ifndef CYBER_PARAMETER_PARAMETER_CLIENT_H_
#define CYBER_PARAMETER_PARAMETER_CLIENT_H_

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "cyber/proto/parameter.pb.h"

#include "cyber/node/reader.h"
#include "cyber/parameter/parameter.h"
#include "cyber/service/client.h"

namespace apollo {
namespace cyber {

class Node;

/**
 * @class ParameterClient
 * @brief Parameter Client used to get/set/list/watch parameters on a remote
 * ParameterServer (supports both zero-DDS V11 Zenoh RPC/PubSub and legacy
 * RTPS).
 */
class ParameterClient {
 public:
  using Param = apollo::cyber::proto::Param;
  using NodeName = apollo::cyber::proto::NodeName;
  using ParamName = apollo::cyber::proto::ParamName;
  using BoolResult = apollo::cyber::proto::BoolResult;
  using Params = apollo::cyber::proto::Params;
  using GetParameterClient = Client<ParamName, Param>;
  using SetParameterClient = Client<Param, BoolResult>;
  using ListParametersClient = Client<NodeName, Params>;
  using ParamChangedCallback = std::function<void(const Parameter&)>;

  ParameterClient(const std::shared_ptr<Node>& node,
                  const std::string& service_node_name);
  ~ParameterClient();

  ParameterClient(const ParameterClient&) = delete;
  ParameterClient& operator=(const ParameterClient&) = delete;
  ParameterClient(ParameterClient&&) = delete;
  ParameterClient& operator=(ParameterClient&&) = delete;

  bool IsReady() const;
  std::string ActiveBackendName() const;

  // Sets the default RPC timeout in milliseconds (0 is clamped to 1 ms).
  void SetDefaultTimeoutMs(uint64_t timeout_ms);
  uint64_t DefaultTimeoutMs() const;

  bool GetParameter(const std::string& param_name, Parameter* parameter);
  bool GetParameterMs(const std::string& param_name, Parameter* parameter,
                      uint64_t timeout_ms);

  bool SetParameter(const Parameter& parameter);
  bool SetParameterMs(const Parameter& parameter, uint64_t timeout_ms);

  bool ListParameters(std::vector<Parameter>* parameters);
  bool ListParametersMs(std::vector<Parameter>* parameters,
                        uint64_t timeout_ms);

  // Subscribe to live parameter change pushes from the target ParameterServer.
  bool WatchParameters(ParamChangedCallback callback);
  void StopWatching();

 private:
  std::shared_ptr<Node> node_;
  std::string service_node_name_;
  std::shared_ptr<GetParameterClient> get_parameter_client_;
  std::shared_ptr<SetParameterClient> set_parameter_client_;
  std::shared_ptr<ListParametersClient> list_parameters_client_;

  std::atomic<uint64_t> default_timeout_ms_{5000};
  std::atomic<bool> closing_{false};
  std::mutex watch_mutex_;
  uint64_t watch_generation_ = 0;
  std::string watched_channel_;
  std::shared_ptr<Reader<Param>> param_event_reader_;
};

}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_PARAMETER_PARAMETER_CLIENT_H_
