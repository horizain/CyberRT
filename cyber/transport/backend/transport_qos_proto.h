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

#ifndef CYBER_TRANSPORT_BACKEND_TRANSPORT_QOS_PROTO_H_
#define CYBER_TRANSPORT_BACKEND_TRANSPORT_QOS_PROTO_H_

#include "cyber/proto/qos_profile.pb.h"
#include "cyber/transport/backend/transport_qos.h"

namespace apollo {
namespace cyber {
namespace transport {

inline TransportQos TransportQosFromProto(const proto::QosProfile& profile) {
  TransportQos qos;
  switch (profile.reliability()) {
    case proto::RELIABILITY_BEST_EFFORT:
      qos.reliability = QosReliability::kBestEffort;
      break;
    case proto::RELIABILITY_RELIABLE:
    case proto::RELIABILITY_SYSTEM_DEFAULT:
    default:
      qos.reliability = QosReliability::kReliable;
      break;
  }

  switch (profile.durability()) {
    case proto::DURABILITY_TRANSIENT_LOCAL:
      qos.durability = QosDurability::kTransientLocal;
      break;
    case proto::DURABILITY_VOLATILE:
    case proto::DURABILITY_SYSTEM_DEFAULT:
    default:
      qos.durability = QosDurability::kVolatile;
      break;
  }

  switch (profile.history()) {
    case proto::HISTORY_KEEP_ALL:
      qos.history = QosHistory::kKeepAll;
      break;
    case proto::HISTORY_KEEP_LAST:
    case proto::HISTORY_SYSTEM_DEFAULT:
    default:
      qos.history = QosHistory::kKeepLast;
      break;
  }

  qos.depth = profile.depth() > 0 ? profile.depth() : 1u;
  qos.deadline_ms = profile.deadline_ms();
  qos.liveliness_lease_ms = profile.liveliness_lease_ms();
  return qos;
}

}  // namespace transport
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_TRANSPORT_BACKEND_TRANSPORT_QOS_PROTO_H_
