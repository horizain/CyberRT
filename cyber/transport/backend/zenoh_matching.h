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

#ifndef CYBER_TRANSPORT_BACKEND_ZENOH_MATCHING_H_
#define CYBER_TRANSPORT_BACKEND_ZENOH_MATCHING_H_

#include <string>

#include "cyber/transport/backend/transport_backend.h"

namespace apollo {
namespace cyber {
namespace transport {

// Optional capability interface implemented only by the native ZenohC
// backend. It exposes publisher matching status without changing the
// ITransportBackend ABI/vtable. Non-native backends do not implement it, so
// dynamic_cast returns nullptr and callers fail closed.
class CYBER_TRANSPORT_EXPORT IZenohMatchingBackend {
 public:
  virtual ~IZenohMatchingBackend() = default;

  // Queries whether the backend's ordinary cached publisher for the exact
  // CyberRT channel currently has at least one matching Zenoh subscriber.
  // Returns false when the backend is not running, the channel is invalid,
  // or the matching query fails (in which case *matching is set to false).
  virtual bool GetMatchingStatus(const std::string& channel,
                                 bool* matching) = 0;
};

}  // namespace transport
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_TRANSPORT_BACKEND_ZENOH_MATCHING_H_
